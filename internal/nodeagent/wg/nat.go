package wg

import (
	"fmt"
	"net"
	"strings"
)

type IPTablesRule struct {
	Table string
	Chain string
	Spec  []string
}

func (r IPTablesRule) CheckArgs() []string {
	return r.buildArgs("-C")
}

func (r IPTablesRule) AddArgs() []string {
	return r.buildArgs("-A")
}

func (r IPTablesRule) DeleteArgs() []string {
	return r.buildArgs("-D")
}

func (r IPTablesRule) buildArgs(op string) []string {
	args := make([]string, 0, len(r.Spec)+4)
	if r.Table != "" {
		args = append(args, "-t", r.Table)
	}
	args = append(args, op, r.Chain)
	args = append(args, r.Spec...)
	return args
}

type CommandRunner interface {
	Run(name string, args ...string) error
}

func ValidateInterfaceName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || len(trimmed) > 15 {
		return fmt.Errorf("invalid interface name length: %q", name)
	}
	if trimmed[0] == '-' {
		return fmt.Errorf("interface name must not start with dash: %q", name)
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'
		if !ok {
			return fmt.Errorf("invalid character in interface name: %q", name)
		}
	}
	return nil
}

func NormalizeSubnetCIDR(addrCIDR string) (string, bool, error) {
	ip, ipNet, err := net.ParseCIDR(strings.TrimSpace(addrCIDR))
	if err != nil || ipNet == nil {
		return "", false, fmt.Errorf("invalid subnet cidr %q", addrCIDR)
	}
	return ipNet.String(), ip.To4() == nil, nil
}

func BuildNATRules(wgIface, addrCIDR, wanIface string) ([]IPTablesRule, bool, error) {
	if err := ValidateInterfaceName(wgIface); err != nil {
		return nil, false, err
	}
	if err := ValidateInterfaceName(wanIface); err != nil {
		return nil, false, err
	}
	subnet, isIPv6, err := NormalizeSubnetCIDR(addrCIDR)
	if err != nil {
		return nil, false, err
	}
	rules := []IPTablesRule{
		{
			Table: "nat",
			Chain: "POSTROUTING",
			Spec:  []string{"-s", subnet, "-o", wanIface, "-j", "MASQUERADE"},
		},
		{
			Table: "",
			Chain: "FORWARD",
			Spec:  []string{"-i", wgIface, "-j", "ACCEPT"},
		},
		{
			Table: "",
			Chain: "FORWARD",
			Spec:  []string{"-o", wgIface, "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
		},
		{
			Table: "mangle",
			Chain: "FORWARD",
			Spec:  []string{"-i", wgIface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"},
		},
	}
	return rules, isIPv6, nil
}

func ApplyNATRules(runner CommandRunner, bin string, rules []IPTablesRule) error {
	if bin == "" {
		bin = "iptables"
	}
	for _, r := range rules {
		if err := runner.Run(bin, r.CheckArgs()...); err == nil {
			continue
		}
		if err := runner.Run(bin, r.AddArgs()...); err != nil {
			return fmt.Errorf("%s %s: %w", bin, strings.Join(r.AddArgs(), " "), err)
		}
	}
	return nil
}

func RemoveNATRules(runner CommandRunner, bin string, rules []IPTablesRule) error {
	if bin == "" {
		bin = "iptables"
	}
	var firstErr error
	for i := len(rules) - 1; i >= 0; i-- {
		r := rules[i]
		if err := runner.Run(bin, r.CheckArgs()...); err != nil {
			continue
		}
		if err := runner.Run(bin, r.DeleteArgs()...); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
