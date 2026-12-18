package threexui

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

func RewriteShareLinks(links []string, publicHost string, baseHost string) []string {
	override := strings.TrimSpace(publicHost)
	fallback := strings.TrimSpace(baseHost)
	out := make([]string, 0, len(links))
	for _, link := range links {
		trimmed := strings.TrimSpace(link)
		if trimmed == "" {
			continue
		}
		out = append(out, RewriteShareLinkHost(trimmed, override, fallback))
	}
	return out
}

func RewriteShareLinkHost(rawURI string, publicHost string, baseHost string) string {
	if strings.HasPrefix(strings.ToLower(rawURI), "vmess://") {
		return rewriteVMessHost(rawURI, publicHost, baseHost)
	}
	parsed, err := url.Parse(rawURI)
	if err != nil || parsed.Host == "" {
		return rawURI
	}
	hostname := parsed.Hostname()
	port := parsed.Port()
	targetHost := resolveTargetHost(hostname, publicHost, baseHost)
	if targetHost == hostname || targetHost == "" {
		return rawURI
	}
	if port != "" {
		parsed.Host = net.JoinHostPort(targetHost, port)
	} else {
		parsed.Host = targetHost
	}
	return parsed.String()
}

func rewriteVMessHost(rawURI string, publicHost string, baseHost string) string {
	b64 := strings.TrimPrefix(rawURI, "vmess://")
	decoded, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(b64)
		if err != nil {
			return rawURI
		}
	}
	var payload map[string]any
	if err := json.Unmarshal(decoded, &payload); err != nil {
		return rawURI
	}
	addStr, _ := payload["add"].(string)
	targetHost := resolveTargetHost(addStr, publicHost, baseHost)
	if targetHost == addStr || targetHost == "" {
		return rawURI
	}
	payload["add"] = targetHost
	reencoded, err := json.Marshal(payload)
	if err != nil {
		return rawURI
	}
	return "vmess://" + base64.StdEncoding.EncodeToString(reencoded)
}

func resolveTargetHost(currentHost string, publicHost string, baseHost string) string {
	if strings.TrimSpace(publicHost) != "" {
		return strings.TrimSpace(publicHost)
	}
	lower := strings.ToLower(strings.TrimSpace(currentHost))
	if lower == "127.0.0.1" || lower == "localhost" || lower == "::1" || lower == "0.0.0.0" || lower == "" {
		if strings.TrimSpace(baseHost) != "" {
			return strings.TrimSpace(baseHost)
		}
	}
	return currentHost
}

type parsedStreamSettings struct {
	Network         string `json:"network"`
	Security        string `json:"security"`
	RealitySettings struct {
		ServerNames []string `json:"serverNames"`
		ShortIds    []string `json:"shortIds"`
		Settings    struct {
			PublicKey   string `json:"publicKey"`
			Fingerprint string `json:"fingerprint"`
			SpiderX     string `json:"spiderX"`
		} `json:"settings"`
	} `json:"realitySettings"`
	TLSSettings struct {
		ServerName string   `json:"serverName"`
		ALPN       []string `json:"alpn"`
		Settings   struct {
			Fingerprint string `json:"fingerprint"`
		} `json:"settings"`
	} `json:"tlsSettings"`
	WSSettings struct {
		Path    string            `json:"path"`
		Host    string            `json:"host"`
		Headers map[string]string `json:"headers"`
	} `json:"wsSettings"`
	GRPCSettings struct {
		ServiceName string `json:"serviceName"`
	} `json:"grpcSettings"`
	XHTTPSettings struct {
		Path string `json:"path"`
		Host string `json:"host"`
		Mode string `json:"mode"`
	} `json:"xhttpSettings"`
}

func BuildDeterministicLinks(inb Inbound, email string, host string) []string {
	clients := ParseInboundClients(inb.Settings)
	var matched *ClientSpec
	for i := range clients {
		if strings.EqualFold(clients[i].Email, email) || clients[i].ID == email || clients[i].Password == email {
			matched = &clients[i]
			break
		}
	}
	if matched == nil {
		return nil
	}

	var stream parsedStreamSettings
	_ = json.Unmarshal([]byte(inb.StreamSettings), &stream)
	network := stream.Network
	if network == "" {
		network = "tcp"
	}
	security := stream.Security
	if security == "" {
		security = "none"
	}

	remark := inb.Remark
	if remark == "" {
		remark = inb.Tag
	}
	if remark != "" {
		remark = remark + "-" + matched.Email
	} else {
		remark = matched.Email
	}

	proto := strings.ToLower(strings.TrimSpace(inb.Protocol))
	switch proto {
	case "vless":
		q := url.Values{}
		q.Set("type", network)
		q.Set("security", security)
		if matched.Flow != "" {
			q.Set("flow", matched.Flow)
		}
		applyStreamQueryParams(q, stream, network, security)
		id := matched.ID
		if id == "" {
			id = matched.UUID
		}
		u := fmt.Sprintf("vless://%s@%s:%d?%s#%s", id, host, inb.Port, q.Encode(), url.QueryEscape(remark))
		return []string{u}

	case "trojan":
		q := url.Values{}
		q.Set("type", network)
		q.Set("security", security)
		applyStreamQueryParams(q, stream, network, security)
		u := fmt.Sprintf("trojan://%s@%s:%d?%s#%s", url.PathEscape(matched.Password), host, inb.Port, q.Encode(), url.QueryEscape(remark))
		return []string{u}

	case "vmess":
		id := matched.ID
		if id == "" {
			id = matched.UUID
		}
		vm := map[string]any{
			"v":    "2",
			"ps":   remark,
			"add":  host,
			"port": strconv.Itoa(inb.Port),
			"id":   id,
			"aid":  "0",
			"net":  network,
			"type": "none",
			"host": "",
			"path": "",
			"tls":  "",
			"sni":  "",
		}
		if security == "tls" {
			vm["tls"] = "tls"
			vm["sni"] = stream.TLSSettings.ServerName
		}
		if network == "ws" {
			vm["path"] = stream.WSSettings.Path
			wsHost := stream.WSSettings.Host
			if wsHost == "" {
				wsHost = stream.WSSettings.Headers["Host"]
			}
			vm["host"] = wsHost
		} else if network == "grpc" {
			vm["path"] = stream.GRPCSettings.ServiceName
		}
		raw, err := json.Marshal(vm)
		if err != nil {
			return nil
		}
		return []string{"vmess://" + base64.StdEncoding.EncodeToString(raw)}

	case "shadowsocks":
		var ssSettings struct {
			Method   string `json:"method"`
			Password string `json:"password"`
		}
		_ = json.Unmarshal([]byte(inb.Settings), &ssSettings)
		method := ssSettings.Method
		if method == "" {
			method = "aes-256-gcm"
		}
		pwd := matched.Password
		if ssSettings.Password != "" && strings.HasPrefix(method, "2022-") {
			pwd = ssSettings.Password + ":" + matched.Password
		}
		cred := base64.StdEncoding.EncodeToString([]byte(method + ":" + pwd))
		return []string{fmt.Sprintf("ss://%s@%s:%d#%s", cred, host, inb.Port, url.QueryEscape(remark))}
	}
	return nil
}

func applyStreamQueryParams(q url.Values, stream parsedStreamSettings, network string, security string) {
	if security == "reality" {
		if stream.RealitySettings.Settings.PublicKey != "" {
			q.Set("pbk", stream.RealitySettings.Settings.PublicKey)
		}
		if stream.RealitySettings.Settings.Fingerprint != "" {
			q.Set("fp", stream.RealitySettings.Settings.Fingerprint)
		}
		if len(stream.RealitySettings.ServerNames) > 0 {
			q.Set("sni", stream.RealitySettings.ServerNames[0])
		}
		if len(stream.RealitySettings.ShortIds) > 0 {
			q.Set("sid", stream.RealitySettings.ShortIds[0])
		}
		if stream.RealitySettings.Settings.SpiderX != "" {
			q.Set("spx", stream.RealitySettings.Settings.SpiderX)
		}
	} else if security == "tls" {
		if stream.TLSSettings.ServerName != "" {
			q.Set("sni", stream.TLSSettings.ServerName)
		}
		if stream.TLSSettings.Settings.Fingerprint != "" {
			q.Set("fp", stream.TLSSettings.Settings.Fingerprint)
		}
		if len(stream.TLSSettings.ALPN) > 0 {
			q.Set("alpn", strings.Join(stream.TLSSettings.ALPN, ","))
		}
	}

	switch network {
	case "ws":
		if stream.WSSettings.Path != "" {
			q.Set("path", stream.WSSettings.Path)
		}
		wsHost := stream.WSSettings.Host
		if wsHost == "" {
			wsHost = stream.WSSettings.Headers["Host"]
		}
		if wsHost != "" {
			q.Set("host", wsHost)
		}
	case "grpc":
		if stream.GRPCSettings.ServiceName != "" {
			q.Set("serviceName", stream.GRPCSettings.ServiceName)
		}
	case "xhttp":
		if stream.XHTTPSettings.Path != "" {
			q.Set("path", stream.XHTTPSettings.Path)
		}
		if stream.XHTTPSettings.Host != "" {
			q.Set("host", stream.XHTTPSettings.Host)
		}
		if stream.XHTTPSettings.Mode != "" {
			q.Set("mode", stream.XHTTPSettings.Mode)
		}
	}
}
