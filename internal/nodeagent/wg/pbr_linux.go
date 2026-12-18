//go:build linux

package wg

import (
	"fmt"
	"net"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type LinuxPBRDriver struct{}

func NewDefaultPBRDriver() PBRDriver {
	return &LinuxPBRDriver{}
}

func (d *LinuxPBRDriver) ApplyBridge(spec PBRBridgeSpec) error {
	if spec.TableID < 200 {
		return fmt.Errorf("refusing to modify reserved routing table %d", spec.TableID)
	}
	_, srcNet, err := net.ParseCIDR(spec.SubnetCIDR)
	if err != nil {
		return fmt.Errorf("parse pbr subnet %q: %w", spec.SubnetCIDR, err)
	}

	lo, err := netlink.LinkByName("lo")
	if err != nil {
		return fmt.Errorf("lookup loopback link: %w", err)
	}

	var defaultDst *net.IPNet
	family := netlink.FAMILY_V4
	if srcNet.IP.To4() != nil {
		_, defaultDst, _ = net.ParseCIDR("0.0.0.0/0")
	} else {
		_, defaultDst, _ = net.ParseCIDR("::/0")
		family = netlink.FAMILY_V6
	}

	localRoute := &netlink.Route{
		LinkIndex: lo.Attrs().Index,
		Table:     spec.TableID,
		Type:      unix.RTN_LOCAL,
		Dst:       defaultDst,
	}
	if err := netlink.RouteReplace(localRoute); err != nil {
		return fmt.Errorf("replace pbr local route in table %d: %w", spec.TableID, err)
	}

	priority := 1000 + spec.TableID
	existingRules, _ := netlink.RuleList(family)
	for _, r := range existingRules {
		if r.Table == spec.TableID && r.Priority == priority && r.Src != nil && r.Src.String() == srcNet.String() {
			return nil
		}
	}

	rule := netlink.NewRule()
	rule.Family = family
	rule.Src = srcNet
	rule.Table = spec.TableID
	rule.Priority = priority
	if err := netlink.RuleAdd(rule); err != nil {
		return fmt.Errorf("add pbr policy rule for %s table %d: %w", spec.SubnetCIDR, spec.TableID, err)
	}
	return nil
}

func (d *LinuxPBRDriver) RemoveBridge(spec PBRBridgeSpec) error {
	if spec.TableID < 200 {
		return fmt.Errorf("refusing to modify reserved routing table %d", spec.TableID)
	}
	_, srcNet, err := net.ParseCIDR(spec.SubnetCIDR)
	if err != nil {
		return nil
	}
	family := netlink.FAMILY_V4
	if srcNet.IP.To4() == nil {
		family = netlink.FAMILY_V6
	}

	priority := 1000 + spec.TableID
	existingRules, _ := netlink.RuleList(family)
	for _, r := range existingRules {
		if r.Table == spec.TableID && r.Priority == priority {
			ruleCopy := r
			_ = netlink.RuleDel(&ruleCopy)
		}
	}

	routes, _ := netlink.RouteListFiltered(family, &netlink.Route{Table: spec.TableID}, netlink.RT_FILTER_TABLE)
	for _, rt := range routes {
		rtCopy := rt
		_ = netlink.RouteDel(&rtCopy)
	}
	return nil
}
