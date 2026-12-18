package tunnelengine

import (
	"fmt"
	"net"
	"time"

	"mixgate/internal/agenthub"
)

type PortCheckSpec struct {
	Port  int    `json:"port"`
	Proto string `json:"proto"`
	Label string `json:"label"`
}

type PortCheckResult struct {
	Port      int    `json:"port"`
	Proto     string `json:"proto"`
	Label     string `json:"label"`
	Listening bool   `json:"listening"`
	Detail    string `json:"detail"`
}

func RequiredIranPorts(cfg agenthub.SyncTunnelItem) []string {
	ports := make([]string, 0, 3)
	mode := NormalizeMode(cfg.Mode)
	carryTCP, carryUDP := EffectiveCarryFlags(cfg)

	if cfg.TransportPort > 0 && mode != "direct" && mode != "icmp" {
		if IsUDPCarrierMode(mode) {
			ports = append(ports, fmt.Sprintf("%d/UDP (Transport)", cfg.TransportPort))
		} else {
			ports = append(ports, fmt.Sprintf("%d/TCP (Transport)", cfg.TransportPort))
		}
	}
	if cfg.ListenPort > 0 {
		if carryTCP && carryUDP {
			ports = append(ports, fmt.Sprintf("%d/TCP+UDP (Forward)", cfg.ListenPort))
		} else if carryUDP {
			ports = append(ports, fmt.Sprintf("%d/UDP (Forward)", cfg.ListenPort))
		} else {
			ports = append(ports, fmt.Sprintf("%d/TCP (Forward)", cfg.ListenPort))
		}
	}
	return ports
}

func CheckLocalPorts(specs []PortCheckSpec) []PortCheckResult {
	results := make([]PortCheckResult, 0, len(specs))
	for _, sp := range specs {
		res := PortCheckResult{
			Port:  sp.Port,
			Proto: sp.Proto,
			Label: sp.Label,
		}
		if sp.Port <= 0 {
			res.Detail = "invalid port"
			results = append(results, res)
			continue
		}
		if sp.Proto == "udp" {
			ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: sp.Port})
			if err != nil {
				res.Listening = true
				res.Detail = fmt.Sprintf("UDP :%d bound locally", sp.Port)
			} else {
				_ = ln.Close()
				res.Listening = false
				res.Detail = fmt.Sprintf("UDP :%d not currently bound", sp.Port)
			}
		} else {
			c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", sp.Port), 500*time.Millisecond)
			if err == nil {
				_ = c.Close()
				res.Listening = true
				res.Detail = fmt.Sprintf("TCP :%d accepting local connections", sp.Port)
			} else {
				res.Listening = false
				res.Detail = fmt.Sprintf("TCP :%d not listening locally: %v", sp.Port, err)
			}
		}
		results = append(results, res)
	}
	return results
}
