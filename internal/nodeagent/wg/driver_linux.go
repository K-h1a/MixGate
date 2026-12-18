//go:build linux

package wg

import (
	"fmt"
	"net"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type LinuxDriver struct{}

func NewDefaultDriver() Driver {
	return &LinuxDriver{}
}

func (d *LinuxDriver) ReconcileInterface(spec InterfaceSpec) error {
	link, err := netlink.LinkByName(spec.InterfaceName)
	if err != nil {
		la := netlink.NewLinkAttrs()
		la.Name = spec.InterfaceName
		la.MTU = spec.MTU
		wgLink := &netlink.Wireguard{LinkAttrs: la}
		if addErr := netlink.LinkAdd(wgLink); addErr != nil {
			return fmt.Errorf("create wg interface %s: %w", spec.InterfaceName, addErr)
		}
		link, err = netlink.LinkByName(spec.InterfaceName)
		if err != nil {
			return fmt.Errorf("lookup created wg interface %s: %w", spec.InterfaceName, err)
		}
	}

	if spec.MTU > 0 && link.Attrs().MTU != spec.MTU {
		if err := netlink.LinkSetMTU(link, spec.MTU); err != nil {
			return fmt.Errorf("set mtu on %s: %w", spec.InterfaceName, err)
		}
	}

	if spec.AddressCIDR != "" {
		addr, err := netlink.ParseAddr(spec.AddressCIDR)
		if err != nil {
			return fmt.Errorf("parse cidr %s: %w", spec.AddressCIDR, err)
		}
		existingAddrs, _ := netlink.AddrList(link, netlink.FAMILY_ALL)
		hasAddr := false
		for _, ea := range existingAddrs {
			if ea.IPNet.String() == addr.IPNet.String() {
				hasAddr = true
				break
			}
		}
		if !hasAddr {
			if err := netlink.AddrReplace(link, addr); err != nil {
				return fmt.Errorf("assign addr %s to %s: %w", spec.AddressCIDR, spec.InterfaceName, err)
			}
		}
	}

	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("bring up %s: %w", spec.InterfaceName, err)
	}

	client, err := wgctrl.New()
	if err != nil {
		return fmt.Errorf("open wgctrl client: %w", err)
	}
	defer client.Close()

	privKey, err := wgtypes.ParseKey(spec.PrivateKey)
	if err != nil {
		return fmt.Errorf("parse wg private key: %w", err)
	}

	peerConfigs := make([]wgtypes.PeerConfig, 0, len(spec.Peers))
	for _, p := range spec.Peers {
		pubKey, err := wgtypes.ParseKey(p.PublicKey)
		if err != nil {
			continue
		}
		allowed := make([]net.IPNet, 0, len(p.AllowedIPs))
		for _, cidr := range p.AllowedIPs {
			_, ipNet, parseErr := net.ParseCIDR(cidr)
			if parseErr == nil && ipNet != nil {
				allowed = append(allowed, *ipNet)
			}
		}
		pc := wgtypes.PeerConfig{
			PublicKey:         pubKey,
			ReplaceAllowedIPs: true,
			AllowedIPs:        allowed,
		}
		if p.PresharedKey != "" {
			if psk, pskErr := wgtypes.ParseKey(p.PresharedKey); pskErr == nil {
				pc.PresharedKey = &psk
			}
		}
		peerConfigs = append(peerConfigs, pc)
	}

	listenPort := spec.ListenPort
	cfg := wgtypes.Config{
		PrivateKey:   &privKey,
		ListenPort:   &listenPort,
		ReplacePeers: true,
		Peers:        peerConfigs,
	}
	if err := client.ConfigureDevice(spec.InterfaceName, cfg); err != nil {
		return fmt.Errorf("configure wg device %s: %w", spec.InterfaceName, err)
	}
	return nil
}

func (d *LinuxDriver) RemoveInterface(name string) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return nil
	}
	return netlink.LinkDel(link)
}

func (d *LinuxDriver) ListPeers(ifaceName string) ([]PeerObservation, error) {
	client, err := wgctrl.New()
	if err != nil {
		return nil, err
	}
	defer client.Close()

	dev, err := client.Device(ifaceName)
	if err != nil {
		return nil, err
	}

	out := make([]PeerObservation, 0, len(dev.Peers))
	for _, p := range dev.Peers {
		endpointIP := ""
		if p.Endpoint != nil && p.Endpoint.IP != nil {
			endpointIP = p.Endpoint.IP.String()
		}
		out = append(out, PeerObservation{
			PublicKey:     p.PublicKey.String(),
			RxBytes:       p.ReceiveBytes,
			TxBytes:       p.TransmitBytes,
			LastHandshake: p.LastHandshakeTime,
			EndpointIP:    endpointIP,
		})
	}
	return out, nil
}
