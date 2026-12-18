package classicvpn

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"

	"mixgate/internal/agenthub"
)

type L2TPSettings struct {
	PSK        string `json:"psk"`
	SubnetCIDR string `json:"subnet_cidr"`
	DNS        string `json:"dns"`
	MTU        int    `json:"mtu"`
}

type IKEv2Settings struct {
	ServerID   string `json:"server_id"`
	SubnetCIDR string `json:"subnet_cidr"`
	DNS        string `json:"dns"`
	MTU        int    `json:"mtu"`
	CAPEM      string `json:"ca_pem,omitempty"`
	CertPEM    string `json:"cert_pem,omitempty"`
	KeyPEM     string `json:"key_pem,omitempty"`
}

type OpenVPNSettings struct {
	Transport     string `json:"transport"`
	Cipher        string `json:"cipher"`
	AuthDigest    string `json:"auth_digest"`
	SubnetCIDR    string `json:"subnet_cidr"`
	DNS           string `json:"dns"`
	MTU           int    `json:"mtu"`
	TLSCryptKey   string `json:"tls_crypt_key"`
	CAPEM         string `json:"ca_pem,omitempty"`
	ServerCertPEM string `json:"server_cert_pem,omitempty"`
	ServerKeyPEM  string `json:"server_key_pem,omitempty"`
}

type ClientConfig struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type Driver interface {
	ApplyFiles(dir string, files map[string][]byte) error
	ReloadService(service string) error
}

type Manager struct {
	dataDir string
	driver  Driver
	mu      sync.Mutex
	active  map[int64]string
}

func NewManager(dataDir string, driver Driver) *Manager {
	if driver == nil {
		driver = NewDefaultDriver()
	}
	return &Manager{
		dataDir: filepath.Join(dataDir, "classicvpn"),
		driver:  driver,
		active:  make(map[int64]string),
	}
}

func GenerateTLSCryptKey() (string, error) {
	raw := make([]byte, 256)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("-----BEGIN OpenVPN Static key V1-----\n")
	for i := 0; i < len(raw); i += 16 {
		b.WriteString(hex.EncodeToString(raw[i:i+16]) + "\n")
	}
	b.WriteString("-----END OpenVPN Static key V1-----\n")
	return b.String(), nil
}

func BuildL2TPConfigs(inb agenthub.SyncInbound, settings L2TPSettings, clients []ClientConfig) map[string][]byte {
	subnet := settings.SubnetCIDR
	if subnet == "" {
		subnet = "10.77.0.0/24"
	}
	dns := settings.DNS
	if dns == "" {
		dns = "1.1.1.1, 8.8.8.8"
	}
	mtu := settings.MTU
	if mtu <= 0 {
		mtu = 1400
	}
	localIP, rangeStart, rangeEnd := subnetRange(subnet)

	ipsecConf := fmt.Sprintf("conn l2tp-%d\n  keyexchange=ikev1\n  authby=secret\n  type=transport\n  leftprotoport=17/1701\n  rightprotoport=17/%%any\n  auto=add\n", inb.InboundID)
	ipsecSecrets := fmt.Sprintf(": PSK \"%s\"\n", escapeQuotes(settings.PSK))
	xl2tpdConf := fmt.Sprintf("[lns l2tp-%d]\nip range = %s-%s\nlocal ip = %s\nrequire chap = yes\nrefuse pap = yes\nrequire authentication = yes\npppoptfile = /etc/ppp/options.xl2tpd.%d\n",
		inb.InboundID, rangeStart, rangeEnd, localIP, inb.InboundID)
	pppOpts := fmt.Sprintf("ms-dns %s\nmtu %d\nmru %d\nauth\nlock\nnodefaultroute\nproxyarp\n", strings.Split(dns, ",")[0], mtu, mtu)

	var chap strings.Builder
	for _, cl := range clients {
		if cl.Username == "" || cl.Password == "" {
			continue
		}
		chap.WriteString(fmt.Sprintf("%s * %s *\n", sanitizeToken(cl.Username), sanitizeToken(cl.Password)))
	}

	return map[string][]byte{
		fmt.Sprintf("l2tp_%d_ipsec.conf", inb.InboundID):    []byte(ipsecConf),
		fmt.Sprintf("l2tp_%d_ipsec.secrets", inb.InboundID): []byte(ipsecSecrets),
		fmt.Sprintf("l2tp_%d_xl2tpd.conf", inb.InboundID):   []byte(xl2tpdConf),
		fmt.Sprintf("l2tp_%d_ppp.options", inb.InboundID):   []byte(pppOpts),
		fmt.Sprintf("l2tp_%d_chap.secrets", inb.InboundID):  []byte(chap.String()),
	}
}

func BuildIKEv2Configs(inb agenthub.SyncInbound, settings IKEv2Settings, clients []ClientConfig) map[string][]byte {
	subnet := settings.SubnetCIDR
	if subnet == "" {
		subnet = "10.78.0.0/24"
	}
	dns := settings.DNS
	if dns == "" {
		dns = "1.1.1.1"
	}
	serverID := settings.ServerID
	if serverID == "" {
		serverID = "vpn.mixgate.local"
	}

	swanConf := fmt.Sprintf("connections {\n  ikev2-%d {\n    version = 2\n    pools = pool-%d\n    local {\n      auth = pubkey\n      id = %s\n    }\n    remote {\n      auth = eap-mschapv2\n      eap_id = %%any\n    }\n    children {\n      net {\n        local_ts = 0.0.0.0/0\n      }\n    }\n  }\n}\npools {\n  pool-%d {\n    addrs = %s\n    dns = %s\n  }\n}\n",
		inb.InboundID, inb.InboundID, sanitizeToken(serverID), inb.InboundID, subnet, dns)

	var secrets strings.Builder
	secrets.WriteString("secrets {\n")
	for i, cl := range clients {
		if cl.Username == "" || cl.Password == "" {
			continue
		}
		secrets.WriteString(fmt.Sprintf("  eap-%d {\n    id = %s\n    secret = \"%s\"\n  }\n",
			i+1, sanitizeToken(cl.Username), escapeQuotes(cl.Password)))
	}
	secrets.WriteString("}\n")

	return map[string][]byte{
		fmt.Sprintf("ikev2_%d_swanctl.conf", inb.InboundID): []byte(swanConf),
		fmt.Sprintf("ikev2_%d_secrets.conf", inb.InboundID): []byte(secrets.String()),
	}
}

func BuildOpenVPNServerConfig(inb agenthub.SyncInbound, settings OpenVPNSettings, clients []ClientConfig) map[string][]byte {
	proto := strings.ToLower(strings.TrimSpace(settings.Transport))
	if proto != "tcp" {
		proto = "udp"
	}
	cipher := settings.Cipher
	if cipher == "" {
		cipher = "AES-256-GCM"
	}
	digest := settings.AuthDigest
	if digest == "" {
		digest = "SHA256"
	}
	subnet := settings.SubnetCIDR
	if subnet == "" {
		subnet = "10.79.0.0/24"
	}
	netIP, mask := cidrToNetworkMask(subnet)
	dns := strings.TrimSpace(strings.Split(settings.DNS, ",")[0])
	if dns == "" {
		dns = "1.1.1.1"
	}

	conf := fmt.Sprintf("port %d\nproto %s\ndev tun\ntopology subnet\nserver %s %s\ndata-ciphers %s\nauth %s\npush \"redirect-gateway def1 bypass-dhcp\"\npush \"dhcp-option DNS %s\"\nkeepalive 10 120\npersist-key\npersist-tun\nverify-client-cert none\nusername-as-common-name\n",
		inb.ListenPort, proto, netIP, mask, cipher, digest, dns)

	var users strings.Builder
	for _, cl := range clients {
		if cl.Username == "" || cl.Password == "" {
			continue
		}
		users.WriteString(fmt.Sprintf("%s:%s\n", sanitizeToken(cl.Username), cl.Password))
	}

	files := map[string][]byte{
		fmt.Sprintf("openvpn_%d.conf", inb.InboundID):  []byte(conf),
		fmt.Sprintf("openvpn_%d.users", inb.InboundID): []byte(users.String()),
	}
	if settings.TLSCryptKey != "" {
		files[fmt.Sprintf("openvpn_%d_ta.key", inb.InboundID)] = []byte(settings.TLSCryptKey)
	}
	return files
}

func BuildOpenVPNClientProfile(host string, port int, settings OpenVPNSettings, client ClientConfig) string {
	proto := strings.ToLower(strings.TrimSpace(settings.Transport))
	if proto != "tcp" {
		proto = "udp"
	}
	cipher := settings.Cipher
	if cipher == "" {
		cipher = "AES-256-GCM"
	}
	digest := settings.AuthDigest
	if digest == "" {
		digest = "SHA256"
	}

	var b strings.Builder
	b.WriteString("client\n")
	b.WriteString("dev tun\n")
	b.WriteString(fmt.Sprintf("proto %s\n", proto))
	b.WriteString(fmt.Sprintf("remote %s %d\n", host, port))
	b.WriteString("resolv-retry infinite\n")
	b.WriteString("nobind\n")
	b.WriteString("persist-key\n")
	b.WriteString("persist-tun\n")
	b.WriteString(fmt.Sprintf("data-ciphers %s\n", cipher))
	b.WriteString(fmt.Sprintf("auth %s\n", digest))
	b.WriteString("remote-cert-tls server\n")
	b.WriteString("<auth-user-pass>\n")
	b.WriteString(client.Username + "\n")
	b.WriteString(client.Password + "\n")
	b.WriteString("</auth-user-pass>\n")
	if settings.CAPEM != "" {
		b.WriteString("<ca>\n" + strings.TrimSpace(settings.CAPEM) + "\n</ca>\n")
	}
	if settings.TLSCryptKey != "" {
		b.WriteString("<tls-crypt>\n" + strings.TrimSpace(settings.TLSCryptKey) + "\n</tls-crypt>\n")
	}
	return b.String()
}

func BuildIKEv2MobileConfig(host string, settings IKEv2Settings, client ClientConfig) string {
	serverID := settings.ServerID
	if serverID == "" {
		serverID = host
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadVersion</key><integer>1</integer>
  <key>PayloadDisplayName</key><string>MixGate IKEv2 (%s)</string>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadType</key><string>com.apple.vpn.managed</string>
      <key>PayloadVersion</key><integer>1</integer>
      <key>VPNType</key><string>IKEv2</string>
      <key>IKEv2</key>
      <dict>
        <key>RemoteAddress</key><string>%s</string>
        <key>RemoteIdentifier</key><string>%s</string>
        <key>AuthenticationMethod</key><string>None</string>
        <key>ExtendedAuthEnabled</key><integer>1</integer>
        <key>AuthName</key><string>%s</string>
        <key>AuthPassword</key><string>%s</string>
      </dict>
    </dict>
  </array>
</dict>
</plist>`, host, host, serverID, client.Username, client.Password)
}

func (m *Manager) Reconcile(inbounds []agenthub.SyncInbound) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	var firstErr error
	reloaded := make(map[string]bool)

	for _, inb := range inbounds {
		if inb.Engine != "classic_vpn" || !inb.Enabled {
			continue
		}
		clients := make([]ClientConfig, 0, len(inb.Clients))
		for _, cl := range inb.Clients {
			if !cl.Enabled {
				continue
			}
			var cc ClientConfig
			if err := json.Unmarshal(cl.Config, &cc); err == nil && cc.Username != "" {
				clients = append(clients, cc)
			}
		}

		var files map[string][]byte
		var svc string
		switch inb.Protocol {
		case "l2tp_ipsec":
			var s L2TPSettings
			_ = json.Unmarshal(inb.Settings, &s)
			files = BuildL2TPConfigs(inb, s, clients)
			svc = "xl2tpd"
		case "ikev2":
			var s IKEv2Settings
			_ = json.Unmarshal(inb.Settings, &s)
			files = BuildIKEv2Configs(inb, s, clients)
			svc = "strongswan"
		case "openvpn":
			var s OpenVPNSettings
			_ = json.Unmarshal(inb.Settings, &s)
			files = BuildOpenVPNServerConfig(inb, s, clients)
			svc = "openvpn"
		default:
			continue
		}

		if err := m.driver.ApplyFiles(m.dataDir, files); err != nil && firstErr == nil {
			firstErr = err
		}
		m.active[inb.InboundID] = inb.Protocol
		if !reloaded[svc] {
			_ = m.driver.ReloadService(svc)
			reloaded[svc] = true
		}
	}
	return firstErr
}

func (m *Manager) StopAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.active = make(map[int64]string)
}

func subnetRange(cidr string) (localIP, startIP, endIP string) {
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil || ip.To4() == nil {
		return "10.77.0.1", "10.77.0.10", "10.77.0.250"
	}
	b := ipNet.IP.To4()
	return fmt.Sprintf("%d.%d.%d.1", b[0], b[1], b[2]),
		fmt.Sprintf("%d.%d.%d.10", b[0], b[1], b[2]),
		fmt.Sprintf("%d.%d.%d.250", b[0], b[1], b[2])
}

func cidrToNetworkMask(cidr string) (string, string) {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil || ipNet.IP.To4() == nil {
		return "10.79.0.0", "255.255.255.0"
	}
	m := ipNet.Mask
	return ipNet.IP.To4().String(), fmt.Sprintf("%d.%d.%d.%d", m[0], m[1], m[2], m[3])
}

func sanitizeToken(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' || r == '@' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func escapeQuotes(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\\", ""), "\"", "")
}
