package xray

import (
	"encoding/json"
	"fmt"
	"strings"

	"mixgate/internal/agenthub"
)

type OutboundWireGuardSettings struct {
	SecretKey      string   `json:"secretKey"`
	PublicKey      string   `json:"publicKey"`
	PresharedKey   string   `json:"presharedKey,omitempty"`
	Endpoint       string   `json:"endpoint"`
	LocalAddresses []string `json:"localAddresses"`
	MTU            int      `json:"mtu"`
	Reserved       []int    `json:"reserved,omitempty"`
	Workers        int      `json:"workers,omitempty"`
}

type OutboundWARPSettings struct {
	SecretKey      string   `json:"secretKey"`
	PublicKey      string   `json:"publicKey"`
	Endpoint       string   `json:"endpoint"`
	LocalAddresses []string `json:"localAddresses"`
	Reserved       []int    `json:"reserved"`
	MTU            int      `json:"mtu"`
	LicenseKey     string   `json:"licenseKey,omitempty"`
}

type OutboundVLESSSettings struct {
	Address       string   `json:"address"`
	Port          int      `json:"port"`
	UUID          string   `json:"uuid"`
	Flow          string   `json:"flow,omitempty"`
	Encryption    string   `json:"encryption"`
	Transport     string   `json:"transport"`
	Path          string   `json:"path,omitempty"`
	Host          string   `json:"host,omitempty"`
	ServiceName   string   `json:"serviceName,omitempty"`
	Mode          string   `json:"mode,omitempty"`
	Security      string   `json:"security"`
	SNI           string   `json:"sni,omitempty"`
	Fingerprint   string   `json:"fingerprint,omitempty"`
	ALPN          []string `json:"alpn,omitempty"`
	PublicKey     string   `json:"publicKey,omitempty"`
	ShortID       string   `json:"shortId,omitempty"`
	SpiderX       string   `json:"spiderX,omitempty"`
	AllowInsecure bool     `json:"allowInsecure,omitempty"`
}

type OutboundVMessSettings struct {
	Address       string   `json:"address"`
	Port          int      `json:"port"`
	UUID          string   `json:"uuid"`
	AlterID       int      `json:"alterId"`
	Security      string   `json:"security"`
	Transport     string   `json:"transport"`
	Path          string   `json:"path,omitempty"`
	Host          string   `json:"host,omitempty"`
	ServiceName   string   `json:"serviceName,omitempty"`
	TLS           bool     `json:"tls"`
	SNI           string   `json:"sni,omitempty"`
	ALPN          []string `json:"alpn,omitempty"`
	Fingerprint   string   `json:"fingerprint,omitempty"`
	AllowInsecure bool     `json:"allowInsecure,omitempty"`
}

func OutboundTag(outboundID int64) string {
	return fmt.Sprintf("out_%d", outboundID)
}

func WGBridgeInboundTag(inboundID int64) string {
	return fmt.Sprintf("in_wg_bridge_%d", inboundID)
}

func WGBridgePort(inboundID int64) int {
	return 42000 + int(inboundID%15000)
}

func buildXrayOutboundEntry(ob agenthub.SyncOutbound) (map[string]any, bool) {
	if !ob.Enabled {
		return nil, false
	}
	tag := OutboundTag(ob.OutboundID)

	switch strings.ToLower(strings.TrimSpace(ob.Protocol)) {
	case "wireguard":
		var cfg OutboundWireGuardSettings
		if err := json.Unmarshal(ob.Settings, &cfg); err != nil || cfg.SecretKey == "" || cfg.PublicKey == "" || cfg.Endpoint == "" {
			return nil, false
		}
		mtu := cfg.MTU
		if mtu <= 0 {
			mtu = 1280
		}
		peer := map[string]any{
			"publicKey": cfg.PublicKey,
			"endpoint":  cfg.Endpoint,
		}
		if cfg.PresharedKey != "" {
			peer["preSharedKey"] = cfg.PresharedKey
		}
		settings := map[string]any{
			"secretKey":  cfg.SecretKey,
			"address":    cfg.LocalAddresses,
			"peers":      []map[string]any{peer},
			"mtu":        mtu,
			"kernelMode": false,
		}
		if len(cfg.Reserved) == 3 {
			settings["reserved"] = cfg.Reserved
		}
		if cfg.Workers > 0 {
			settings["workers"] = cfg.Workers
		}
		return map[string]any{
			"tag":      tag,
			"protocol": "wireguard",
			"settings": settings,
		}, true

	case "warp":
		var cfg OutboundWARPSettings
		if err := json.Unmarshal(ob.Settings, &cfg); err != nil || cfg.SecretKey == "" {
			return nil, false
		}
		pubKey := cfg.PublicKey
		if pubKey == "" {
			pubKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
		}
		endpoint := cfg.Endpoint
		if endpoint == "" {
			endpoint = "engage.cloudflareclient.com:2408"
		}
		mtu := cfg.MTU
		if mtu <= 0 {
			mtu = 1280
		}
		addrs := cfg.LocalAddresses
		if len(addrs) == 0 {
			addrs = []string{"172.16.0.2/32"}
		}
		settings := map[string]any{
			"secretKey": cfg.SecretKey,
			"address":   addrs,
			"peers": []map[string]any{
				{
					"publicKey": pubKey,
					"endpoint":  endpoint,
				},
			},
			"mtu":        mtu,
			"kernelMode": false,
		}
		if len(cfg.Reserved) == 3 {
			settings["reserved"] = cfg.Reserved
		}
		return map[string]any{
			"tag":      tag,
			"protocol": "wireguard",
			"settings": settings,
		}, true

	case "vless":
		var cfg OutboundVLESSSettings
		if err := json.Unmarshal(ob.Settings, &cfg); err != nil || cfg.Address == "" || cfg.Port <= 0 || cfg.UUID == "" {
			return nil, false
		}
		enc := cfg.Encryption
		if enc == "" {
			enc = "none"
		}
		user := map[string]any{
			"id":         cfg.UUID,
			"encryption": enc,
		}
		if cfg.Flow != "" {
			user["flow"] = cfg.Flow
		}
		return map[string]any{
			"tag":      tag,
			"protocol": "vless",
			"settings": map[string]any{
				"vnext": []map[string]any{
					{
						"address": cfg.Address,
						"port":    cfg.Port,
						"users":   []map[string]any{user},
					},
				},
			},
			"streamSettings": buildOutboundStreamSettings(
				cfg.Transport, cfg.Path, cfg.Host, cfg.ServiceName, cfg.Mode,
				cfg.Security, cfg.SNI, cfg.Fingerprint, cfg.ALPN,
				cfg.PublicKey, cfg.ShortID, cfg.SpiderX, cfg.AllowInsecure,
			),
		}, true

	case "vmess":
		var cfg OutboundVMessSettings
		if err := json.Unmarshal(ob.Settings, &cfg); err != nil || cfg.Address == "" || cfg.Port <= 0 || cfg.UUID == "" {
			return nil, false
		}
		sec := cfg.Security
		if sec == "" {
			sec = "auto"
		}
		streamSec := "none"
		if cfg.TLS {
			streamSec = "tls"
		}
		return map[string]any{
			"tag":      tag,
			"protocol": "vmess",
			"settings": map[string]any{
				"vnext": []map[string]any{
					{
						"address": cfg.Address,
						"port":    cfg.Port,
						"users": []map[string]any{
							{
								"id":       cfg.UUID,
								"alterId":  cfg.AlterID,
								"security": sec,
							},
						},
					},
				},
			},
			"streamSettings": buildOutboundStreamSettings(
				cfg.Transport, cfg.Path, cfg.Host, cfg.ServiceName, "",
				streamSec, cfg.SNI, cfg.Fingerprint, cfg.ALPN,
				"", "", "", cfg.AllowInsecure,
			),
		}, true

	default:
		return nil, false
	}
}

func buildOutboundStreamSettings(
	transport, path, host, serviceName, mode,
	security, sni, fingerprint string, alpn []string,
	publicKey, shortID, spiderX string, allowInsecure bool,
) map[string]any {
	netType := normalizeNetwork(transport)
	sec := strings.ToLower(strings.TrimSpace(security))
	if sec == "" {
		sec = "none"
	}

	out := map[string]any{
		"network":  netType,
		"security": sec,
	}

	switch netType {
	case "ws":
		wsPath := path
		if wsPath == "" {
			wsPath = "/"
		}
		wsObj := map[string]any{"path": wsPath}
		if host != "" {
			wsObj["host"] = host
		}
		out["wsSettings"] = wsObj
	case "grpc":
		svc := serviceName
		if svc == "" {
			svc = "grpc"
		}
		out["grpcSettings"] = map[string]any{"serviceName": svc}
	case "httpupgrade":
		huPath := path
		if huPath == "" {
			huPath = "/"
		}
		huObj := map[string]any{"path": huPath}
		if host != "" {
			huObj["host"] = host
		}
		out["httpupgradeSettings"] = huObj
	case "xhttp":
		xPath := path
		if xPath == "" {
			xPath = "/"
		}
		xMode := mode
		if xMode == "" {
			xMode = "auto"
		}
		xObj := map[string]any{
			"path": xPath,
			"mode": xMode,
		}
		if host != "" {
			xObj["host"] = host
		}
		out["xhttpSettings"] = xObj
	}

	switch sec {
	case "tls":
		tlsObj := map[string]any{
			"allowInsecure": allowInsecure,
		}
		if sni != "" {
			tlsObj["serverName"] = sni
		}
		if fingerprint != "" {
			tlsObj["fingerprint"] = fingerprint
		}
		if len(alpn) > 0 {
			tlsObj["alpn"] = alpn
		}
		out["tlsSettings"] = tlsObj
	case "reality":
		rObj := map[string]any{
			"publicKey": publicKey,
		}
		if sni != "" {
			rObj["serverName"] = sni
		}
		if fingerprint != "" {
			rObj["fingerprint"] = fingerprint
		} else {
			rObj["fingerprint"] = "chrome"
		}
		if shortID != "" {
			rObj["shortId"] = shortID
		}
		if spiderX != "" {
			rObj["spiderX"] = spiderX
		}
		out["realitySettings"] = rObj
	}

	return out
}

func buildWGBridgeInbound(inboundID int64) map[string]any {
	return map[string]any{
		"tag":      WGBridgeInboundTag(inboundID),
		"listen":   "127.0.0.1",
		"port":     WGBridgePort(inboundID),
		"protocol": "dokodemo-door",
		"settings": map[string]any{
			"network":        "tcp,udp",
			"followRedirect": true,
		},
		"streamSettings": map[string]any{
			"sockopt": map[string]any{
				"tproxy": "tproxy",
			},
		},
		"sniffing": map[string]any{
			"enabled":      true,
			"destOverride": []string{"http", "tls", "quic"},
		},
	}
}

func BuildAntiBanRules(policy *agenthub.AntiBanPolicy) []map[string]any {
	if policy == nil {
		return nil
	}
	rules := make([]map[string]any, 0, 3)
	if policy.BlockPrivate {
		rules = append(rules, map[string]any{
			"type": "field",
			"ip": []string{
				"geoip:private",
				"10.0.0.0/8",
				"172.16.0.0/12",
				"192.168.0.0/16",
				"100.64.0.0/10",
				"169.254.0.0/16",
				"fc00::/7",
			},
			"outboundTag": "block",
		})
	}
	if policy.BlockBitTorrent {
		rules = append(rules, map[string]any{
			"type":        "field",
			"protocol":    []string{"bittorrent"},
			"outboundTag": "block",
		})
	}
	if policy.BlockAbusePorts {
		rules = append(rules, map[string]any{
			"type":        "field",
			"port":        "25,465,587,2525,3544",
			"outboundTag": "block",
		})
	}
	return rules
}

func buildIsolatedRoutingRules(
	inbounds []agenthub.SyncInbound,
	enabledOutbounds map[int64]bool,
	rules []agenthub.SyncRoutingRule,
) ([]map[string]any, []map[string]any) {
	return buildIsolatedRoutingRulesWithPolicy(inbounds, enabledOutbounds, rules, nil)
}

func buildIsolatedRoutingRulesWithPolicy(
	inbounds []agenthub.SyncInbound,
	enabledOutbounds map[int64]bool,
	rules []agenthub.SyncRoutingRule,
	policy *agenthub.AntiBanPolicy,
) ([]map[string]any, []map[string]any) {
	inboundByID := make(map[int64]agenthub.SyncInbound, len(inbounds))
	for _, inb := range inbounds {
		if inb.Enabled {
			inboundByID[inb.InboundID] = inb
		}
	}

	bridgeInbounds := make([]map[string]any, 0)
	xrayRules := []map[string]any{
		{
			"type":        "field",
			"inboundTag":  []string{"api"},
			"outboundTag": "api",
		},
	}
	xrayRules = append(xrayRules, BuildAntiBanRules(policy)...)

	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		inb, ok := inboundByID[rule.InboundID]
		if !ok {
			continue
		}

		inboundTag := inb.Tag
		if inb.Engine == "kernel_wg" {
			inboundTag = WGBridgeInboundTag(inb.InboundID)
			bridgeInbounds = append(bridgeInbounds, buildWGBridgeInbound(inb.InboundID))
		}

		if rule.BlockPrivateIPs {
			xrayRules = append(xrayRules, map[string]any{
				"type":        "field",
				"inboundTag":  []string{inboundTag},
				"ip":          []string{"geoip:private"},
				"outboundTag": "block",
			})
		}

		if len(rule.IPBlacklist) > 0 {
			xrayRules = append(xrayRules, map[string]any{
				"type":        "field",
				"inboundTag":  []string{inboundTag},
				"ip":          rule.IPBlacklist,
				"outboundTag": "block",
			})
		}

		hasValidWARP := rule.UseWARP && rule.WARPOutboundID != nil && enabledOutbounds[*rule.WARPOutboundID]
		hasValidOutbound := rule.OutboundID != nil && enabledOutbounds[*rule.OutboundID]

		if len(rule.IPWhitelist) > 0 {
			if rule.WhitelistMode == "strict_allow_only" {
				targetTag := "direct"
				if hasValidWARP && (rule.WARPMode == "" || rule.WARPMode == "all") {
					targetTag = OutboundTag(*rule.WARPOutboundID)
				} else if hasValidOutbound {
					targetTag = OutboundTag(*rule.OutboundID)
				}
				xrayRules = append(xrayRules, map[string]any{
					"type":        "field",
					"inboundTag":  []string{inboundTag},
					"ip":          rule.IPWhitelist,
					"outboundTag": targetTag,
				})
				xrayRules = append(xrayRules, map[string]any{
					"type":        "field",
					"inboundTag":  []string{inboundTag},
					"network":     "tcp,udp",
					"outboundTag": "block",
				})
				continue
			}

			xrayRules = append(xrayRules, map[string]any{
				"type":        "field",
				"inboundTag":  []string{inboundTag},
				"ip":          rule.IPWhitelist,
				"outboundTag": "direct",
			})
		}

		warpCoversAll := false
		if hasValidWARP {
			warpTag := OutboundTag(*rule.WARPOutboundID)
			if rule.WARPMode == "domains_only" {
				if len(rule.WARPDomains) > 0 {
					xrayRules = append(xrayRules, map[string]any{
						"type":        "field",
						"inboundTag":  []string{inboundTag},
						"domain":      rule.WARPDomains,
						"outboundTag": warpTag,
					})
				}
			} else {
				xrayRules = append(xrayRules, map[string]any{
					"type":        "field",
					"inboundTag":  []string{inboundTag},
					"network":     "tcp,udp",
					"outboundTag": warpTag,
				})
				warpCoversAll = true
			}
		}

		if hasValidOutbound && !warpCoversAll {
			xrayRules = append(xrayRules, map[string]any{
				"type":        "field",
				"inboundTag":  []string{inboundTag},
				"network":     "tcp,udp",
				"outboundTag": OutboundTag(*rule.OutboundID),
			})
		}
	}

	return bridgeInbounds, xrayRules
}
