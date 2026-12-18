package netprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var DefaultRealityTargets = []string{
	"www.microsoft.com:443",
	"dl.google.com:443",
	"www.apple.com:443",
	"swdist.apple.com:443",
	"yahoo.com:443",
	"cdn.cloudflare.com:443",
	"aws.amazon.com:443",
	"www.samsung.com:443",
	"www.oracle.com:443",
	"www.intel.com:443",
	"www.nvidia.com:443",
	"updates.cdn-apple.com:443",
	"www.amd.com:443",
	"www.cisco.com:443",
}

type RealityProbeResult struct {
	Target     string   `json:"target"`
	Domain     string   `json:"domain"`
	PingMs     int64    `json:"ping_ms"`
	Reachable  bool     `json:"reachable"`
	TLS13      bool     `json:"tls13"`
	H2         bool     `json:"h2"`
	CertIssuer string   `json:"cert_issuer"`
	SANDomains []string `json:"san_domains"`
	Error      string   `json:"error,omitempty"`
}

type ProbeOptions struct {
	Xver       int
	Timeout    time.Duration
	RootCAs    *x509.CertPool
	ServerName string
}

func NormalizeTarget(raw string) (string, string) {
	cleaned := strings.TrimSpace(raw)
	cleaned = strings.TrimPrefix(cleaned, "https://")
	cleaned = strings.TrimPrefix(cleaned, "http://")
	if slash := strings.IndexByte(cleaned, '/'); slash >= 0 {
		cleaned = cleaned[:slash]
	}
	if cleaned == "" {
		return "", ""
	}
	host, port, err := net.SplitHostPort(cleaned)
	if err != nil {
		host = strings.Trim(cleaned, "[]")
		port = "443"
	}
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(host, port), host
}

func BuildProxyProtocolV1Header(srcAddr, dstAddr net.Addr) ([]byte, error) {
	srcTCP, ok1 := srcAddr.(*net.TCPAddr)
	dstTCP, ok2 := dstAddr.(*net.TCPAddr)
	if !ok1 || !ok2 {
		return nil, fmt.Errorf("non-tcp address for proxy protocol v1")
	}
	srcIP4 := srcTCP.IP.To4()
	dstIP4 := dstTCP.IP.To4()
	if srcIP4 != nil && dstIP4 != nil {
		line := fmt.Sprintf("PROXY TCP4 %s %s %d %d\r\n", srcIP4.String(), dstIP4.String(), srcTCP.Port, dstTCP.Port)
		return []byte(line), nil
	}
	srcIP6 := srcTCP.IP.To16()
	dstIP6 := dstTCP.IP.To16()
	if srcIP6 == nil || dstIP6 == nil {
		return nil, fmt.Errorf("invalid IP address for proxy protocol v1")
	}
	line := fmt.Sprintf("PROXY TCP6 %s %s %d %d\r\n", srcIP6.String(), dstIP6.String(), srcTCP.Port, dstTCP.Port)
	return []byte(line), nil
}

func BuildProxyProtocolV2Header(srcAddr, dstAddr net.Addr) ([]byte, error) {
	srcTCP, ok1 := srcAddr.(*net.TCPAddr)
	dstTCP, ok2 := dstAddr.(*net.TCPAddr)
	if !ok1 || !ok2 {
		return nil, fmt.Errorf("non-tcp address for proxy protocol v2")
	}
	sig := []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}
	srcIP4 := srcTCP.IP.To4()
	dstIP4 := dstTCP.IP.To4()
	if srcIP4 != nil && dstIP4 != nil {
		buf := make([]byte, 0, 28)
		buf = append(buf, sig...)
		buf = append(buf, 0x21, 0x11)
		buf = binary.BigEndian.AppendUint16(buf, 12)
		buf = append(buf, srcIP4...)
		buf = append(buf, dstIP4...)
		buf = binary.BigEndian.AppendUint16(buf, uint16(srcTCP.Port))
		buf = binary.BigEndian.AppendUint16(buf, uint16(dstTCP.Port))
		return buf, nil
	}
	srcIP6 := srcTCP.IP.To16()
	dstIP6 := dstTCP.IP.To16()
	if srcIP6 == nil || dstIP6 == nil {
		return nil, fmt.Errorf("invalid IP address for proxy protocol v2")
	}
	buf := make([]byte, 0, 52)
	buf = append(buf, sig...)
	buf = append(buf, 0x21, 0x21)
	buf = binary.BigEndian.AppendUint16(buf, 36)
	buf = append(buf, srcIP6...)
	buf = append(buf, dstIP6...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(srcTCP.Port))
	buf = binary.BigEndian.AppendUint16(buf, uint16(dstTCP.Port))
	return buf, nil
}

func ProbeRealityTarget(ctx context.Context, rawTarget string, opts ProbeOptions) RealityProbeResult {
	target, domain := NormalizeTarget(rawTarget)
	res := RealityProbeResult{
		Target:     target,
		Domain:     domain,
		SANDomains: []string{},
	}
	if target == "" || domain == "" {
		res.Error = "invalid target"
		return res
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if timeout > 10*time.Second {
		timeout = 10 * time.Second
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(probeCtx, "tcp", target)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer rawConn.Close()

	if deadline, ok := probeCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	}

	if opts.Xver == 1 || opts.Xver == 2 {
		var hdr []byte
		if opts.Xver == 1 {
			hdr, err = BuildProxyProtocolV1Header(rawConn.LocalAddr(), rawConn.RemoteAddr())
		} else {
			hdr, err = BuildProxyProtocolV2Header(rawConn.LocalAddr(), rawConn.RemoteAddr())
		}
		if err != nil {
			res.Error = err.Error()
			return res
		}
		if _, err := rawConn.Write(hdr); err != nil {
			res.Error = fmt.Sprintf("proxy protocol v%d write: %v", opts.Xver, err)
			return res
		}
	}

	serverName := domain
	if opts.ServerName != "" {
		serverName = opts.ServerName
	}

	tlsCfg := &tls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"h2"},
		RootCAs:    opts.RootCAs,
	}

	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(probeCtx); err != nil {
		res.PingMs = time.Since(start).Milliseconds()
		res.Error = err.Error()
		return res
	}

	elapsed := time.Since(start).Milliseconds()
	if elapsed < 1 {
		elapsed = 1
	}
	state := tlsConn.ConnectionState()
	res.Reachable = true
	res.PingMs = elapsed
	res.TLS13 = state.Version == tls.VersionTLS13
	res.H2 = state.NegotiatedProtocol == "h2"

	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		if leaf.Issuer.CommonName != "" {
			res.CertIssuer = leaf.Issuer.CommonName
		} else if len(leaf.Issuer.Organization) > 0 {
			res.CertIssuer = leaf.Issuer.Organization[0]
		}
		if len(leaf.DNSNames) > 0 {
			limit := len(leaf.DNSNames)
			if limit > 12 {
				limit = 12
			}
			res.SANDomains = append(res.SANDomains, leaf.DNSNames[:limit]...)
		}
	}

	return res
}

func ProbeRealityTargets(ctx context.Context, targets []string, opts ProbeOptions) []RealityProbeResult {
	list := targets
	if len(list) == 0 {
		list = DefaultRealityTargets
	}

	seen := make(map[string]bool, len(list))
	deduped := make([]string, 0, len(list))
	for _, raw := range list {
		norm, _ := NormalizeTarget(raw)
		if norm == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		deduped = append(deduped, norm)
		if len(deduped) >= 32 {
			break
		}
	}

	results := make([]RealityProbeResult, len(deduped))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 10)

	for idx, target := range deduped {
		wg.Add(1)
		go func(i int, t string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = ProbeRealityTarget(ctx, t, opts)
		}(idx, target)
	}
	wg.Wait()

	SortProbeResults(results)
	return results
}

func SortProbeResults(results []RealityProbeResult) {
	sort.SliceStable(results, func(i, j int) bool {
		a, b := results[i], results[j]
		aOptimal := a.Reachable && a.TLS13 && a.H2
		bOptimal := b.Reachable && b.TLS13 && b.H2
		if aOptimal != bOptimal {
			return aOptimal
		}
		if a.Reachable != b.Reachable {
			return a.Reachable
		}
		if a.Reachable && b.Reachable && a.PingMs != b.PingMs {
			return a.PingMs < b.PingMs
		}
		return a.Domain < b.Domain
	})
}

func ParseOptionalPort(portStr string, fallback int) int {
	p, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || p < 1 || p > 65535 {
		return fallback
	}
	return p
}
