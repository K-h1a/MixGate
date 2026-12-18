//go:build linux

package wg

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type execCommandRunner struct{}

func (execCommandRunner) Run(name string, args ...string) error {
	binPath, err := exec.LookPath(name)
	if err != nil {
		return err
	}
	cmd := exec.Command(binPath, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}

type trackedNAT struct {
	bin   string
	rules []IPTablesRule
}

type LinuxDriver struct {
	mu         sync.Mutex
	appliedNAT map[string]trackedNAT
}

func NewDefaultDriver() Driver {
	return &LinuxDriver{
		appliedNAT: make(map[string]trackedNAT),
	}
}

func (d *LinuxDriver) ReconcileInterface(spec InterfaceSpec) error {
	if err := ValidateInterfaceName(spec.InterfaceName); err != nil {
		return err
	}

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

	if err := d.configureNATAndForwarding(spec); err != nil {
		return fmt.Errorf("configure wg nat on %s: %w", spec.InterfaceName, err)
	}
	return nil
}

func (d *LinuxDriver) configureNATAndForwarding(spec InterfaceSpec) error {
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0o644); err != nil {
		return fmt.Errorf("enable ipv4 ip_forward: %w", err)
	}
	if spec.AddressCIDR == "" {
		return nil
	}
	_, isIPv6, err := NormalizeSubnetCIDR(spec.AddressCIDR)
	if err != nil {
		return err
	}
	if isIPv6 {
		_ = os.WriteFile("/proc/sys/net/ipv6/conf/all/forwarding", []byte("1\n"), 0o644)
	}

	wanIface, err := detectDefaultEgressInterface(isIPv6)
	if err != nil {
		return fmt.Errorf("detect default egress interface: %w", err)
	}
	rules, _, err := BuildNATRules(spec.InterfaceName, spec.AddressCIDR, wanIface)
	if err != nil {
		return err
	}
	bin := "iptables"
	if isIPv6 {
		bin = "ip6tables"
	}

	runner := execCommandRunner{}
	d.mu.Lock()
	if prev, exists := d.appliedNAT[spec.InterfaceName]; exists {
		_ = RemoveNATRules(runner, prev.bin, prev.rules)
	}
	d.mu.Unlock()

	if err := ApplyNATRules(runner, bin, rules); err != nil {
		return err
	}

	d.mu.Lock()
	d.appliedNAT[spec.InterfaceName] = trackedNAT{bin: bin, rules: rules}
	d.mu.Unlock()
	return nil
}

func detectDefaultEgressInterface(isIPv6 bool) (string, error) {
	family := netlink.FAMILY_V4
	if isIPv6 {
		family = netlink.FAMILY_V6
	}
	routes, err := netlink.RouteList(nil, family)
	if err != nil {
		return "", err
	}
	for _, r := range routes {
		if isDefaultRoute(r.Dst) && r.LinkIndex > 0 {
			link, lErr := netlink.LinkByIndex(r.LinkIndex)
			if lErr == nil && link != nil && link.Attrs() != nil {
				name := strings.TrimSpace(link.Attrs().Name)
				if name != "" && name != "lo" {
					return name, nil
				}
			}
		}
	}
	return "", fmt.Errorf("no default route found")
}

func isDefaultRoute(dst *net.IPNet) bool {
	if dst == nil {
		return true
	}
	ones, _ := dst.Mask.Size()
	return ones == 0
}

func (d *LinuxDriver) RemoveInterface(name string) error {
	d.mu.Lock()
	prev, exists := d.appliedNAT[name]
	delete(d.appliedNAT, name)
	d.mu.Unlock()

	if exists {
		_ = RemoveNATRules(execCommandRunner{}, prev.bin, prev.rules)
	}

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
