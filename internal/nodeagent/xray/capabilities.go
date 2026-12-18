package xray

import (
	"fmt"
	"strings"
)

func NormalizeNetwork(netType string) string {
	n := strings.ToLower(strings.TrimSpace(netType))
	if n == "" || n == "tcp" {
		return "raw"
	}
	return n
}

func NormalizeSecurity(sec string) string {
	s := strings.ToLower(strings.TrimSpace(sec))
	if s == "" {
		return "none"
	}
	return s
}

func CanEnableReality(protocol, network string) bool {
	p := strings.ToLower(strings.TrimSpace(protocol))
	if p != "vless" && p != "trojan" {
		return false
	}
	n := NormalizeNetwork(network)
	return n == "raw" || n == "xhttp" || n == "grpc"
}

func CanEnableTLS(protocol, network string) bool {
	p := strings.ToLower(strings.TrimSpace(protocol))
	if p == "hysteria2" {
		return true
	}
	switch p {
	case "vless", "vmess", "trojan", "shadowsocks", "http":
	default:
		return false
	}
	n := NormalizeNetwork(network)
	return n == "raw" || n == "xhttp" || n == "ws" || n == "grpc" || n == "httpupgrade"
}

func CanUseFlow(protocol, network, security string) bool {
	p := strings.ToLower(strings.TrimSpace(protocol))
	n := NormalizeNetwork(network)
	s := NormalizeSecurity(security)
	return p == "vless" && n == "raw" && (s == "tls" || s == "reality")
}

func CanUseRawHeader(network, security string) bool {
	return NormalizeNetwork(network) == "raw" && NormalizeSecurity(security) != "reality"
}

func CanAcceptProxyProtocol(network string) bool {
	n := NormalizeNetwork(network)
	return n == "raw" || n == "ws" || n == "httpupgrade"
}

func EffectiveFlowWithSecurity(protocol, network, security, flow string) string {
	if !CanUseFlow(protocol, network, security) {
		return ""
	}
	return strings.TrimSpace(flow)
}

func ValidateAndNormalizeInbound(protocol string, settings *InboundSettings) error {
	p := strings.ToLower(strings.TrimSpace(protocol))
	netType := NormalizeNetwork(settings.Stream.Network)
	sec := NormalizeSecurity(settings.Stream.Security)

	if p == "hysteria2" {
		if sec == "reality" {
			return fmt.Errorf("reality is not supported for protocol %q", p)
		}
		netType = "raw"
		if sec == "none" {
			sec = "tls"
		}
	}

	if sec == "reality" && !CanEnableReality(p, netType) {
		return fmt.Errorf("reality is not supported for protocol %q with transport %q", p, netType)
	}
	if sec == "tls" && !CanEnableTLS(p, netType) {
		return fmt.Errorf("tls is not supported for protocol %q with transport %q", p, netType)
	}

	settings.Stream.Network = netType
	settings.Stream.Security = sec

	if !CanUseRawHeader(netType, sec) {
		settings.Stream.Raw.HeaderType = "none"
		settings.Stream.Raw.HTTPPath = ""
		settings.Stream.Raw.HTTPHost = ""
		settings.Stream.Raw.HTTPHeaders = nil
	}

	settings.Flow = EffectiveFlowWithSecurity(p, netType, sec, settings.Flow)

	if !CanAcceptProxyProtocol(netType) {
		settings.Stream.Raw.AcceptProxyProtocol = false
		settings.Stream.WS.AcceptProxyProtocol = false
		settings.Stream.HTTPUpgrade.AcceptProxyProtocol = false
		settings.Stream.Sockopt.AcceptProxyProtocol = false
	}

	if sec == "reality" && settings.Stream.Reality.Dest != "" && len(settings.Stream.Reality.ServerNames) == 0 {
		hostOnly, _, _ := strings.Cut(strings.TrimSpace(settings.Stream.Reality.Dest), ":")
		if hostOnly != "" {
			settings.Stream.Reality.ServerNames = []string{hostOnly}
		}
	}

	return nil
}
