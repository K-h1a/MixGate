package xray

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"golang.org/x/crypto/curve25519"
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

func DeriveRealityPublicKey(privateKey string) (string, error) {
	trimmed := strings.TrimSpace(privateKey)
	if trimmed == "" {
		return "", fmt.Errorf("empty reality private key")
	}
	var raw []byte
	var err error
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		raw, err = enc.DecodeString(trimmed)
		if err == nil && len(raw) == 32 {
			break
		}
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("invalid reality private key length")
	}
	var priv, pub [32]byte
	copy(priv[:], raw)
	curve25519.ScalarBaseMult(&pub, &priv)
	return base64.RawURLEncoding.EncodeToString(pub[:]), nil
}

type legacyRealitySettings struct {
	Show        bool     `json:"show"`
	Dest        string   `json:"dest"`
	Xver        int      `json:"xver"`
	ServerNames []string `json:"serverNames"`
	PrivateKey  string   `json:"privateKey"`
	PublicKey   string   `json:"publicKey"`
	ShortIds    []string `json:"shortIds"`
	SpiderX     string   `json:"spiderX"`
	Fingerprint string   `json:"fingerprint"`
}

type legacyFlatInboundSettings struct {
	Network  string                 `json:"network"`
	Security string                 `json:"security"`
	Reality  *legacyRealitySettings `json:"reality"`
}

func ParseInboundSettings(raw []byte) (InboundSettings, error) {
	var settings InboundSettings
	if len(raw) == 0 {
		return settings, nil
	}
	if err := json.Unmarshal(raw, &settings); err != nil {
		return settings, err
	}
	var legacy legacyFlatInboundSettings
	if err := json.Unmarshal(raw, &legacy); err == nil {
		if settings.Stream.Network == "" && legacy.Network != "" {
			settings.Stream.Network = legacy.Network
		}
		if (settings.Stream.Security == "" || settings.Stream.Security == "none") && legacy.Security != "" {
			settings.Stream.Security = legacy.Security
		}
		if legacy.Reality != nil {
			r := &settings.Stream.Reality
			if r.Dest == "" && legacy.Reality.Dest != "" {
				r.Dest = legacy.Reality.Dest
			}
			if len(r.ServerNames) == 0 && len(legacy.Reality.ServerNames) > 0 {
				r.ServerNames = legacy.Reality.ServerNames
			}
			if r.PrivateKey == "" && legacy.Reality.PrivateKey != "" {
				r.PrivateKey = legacy.Reality.PrivateKey
			}
			if r.PublicKey == "" && legacy.Reality.PublicKey != "" {
				r.PublicKey = legacy.Reality.PublicKey
			}
			if len(r.ShortIds) == 0 && len(legacy.Reality.ShortIds) > 0 {
				r.ShortIds = legacy.Reality.ShortIds
			}
			if r.SpiderX == "" && legacy.Reality.SpiderX != "" {
				r.SpiderX = legacy.Reality.SpiderX
			}
			if r.Fingerprint == "" && legacy.Reality.Fingerprint != "" {
				r.Fingerprint = legacy.Reality.Fingerprint
			}
		}
	}
	if NormalizeSecurity(settings.Stream.Security) == "reality" {
		if settings.Stream.Reality.PublicKey == "" && settings.Stream.Reality.PrivateKey != "" {
			if pub, err := DeriveRealityPublicKey(settings.Stream.Reality.PrivateKey); err == nil {
				settings.Stream.Reality.PublicKey = pub
			}
		}
	}
	return settings, nil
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

	if sec == "reality" {
		if settings.Stream.Reality.Dest != "" && len(settings.Stream.Reality.ServerNames) == 0 {
			hostOnly, _, _ := strings.Cut(strings.TrimSpace(settings.Stream.Reality.Dest), ":")
			if hostOnly != "" {
				settings.Stream.Reality.ServerNames = []string{hostOnly}
			}
		}
		if settings.Stream.Reality.PublicKey == "" && settings.Stream.Reality.PrivateKey != "" {
			if pub, err := DeriveRealityPublicKey(settings.Stream.Reality.PrivateKey); err == nil {
				settings.Stream.Reality.PublicKey = pub
			}
		}
		if strings.TrimSpace(settings.Stream.Reality.Fingerprint) == "" {
			settings.Stream.Reality.Fingerprint = "chrome"
		}
		if strings.TrimSpace(settings.Stream.Reality.SpiderX) == "" {
			settings.Stream.Reality.SpiderX = "/"
		}
	}

	return nil
}
