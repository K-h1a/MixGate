package netsec

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

const DefaultMaxRedirects = 3

var blockedPrefixes = mustParsePrefixes([]string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.0.2.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"255.255.255.255/32",
	"::/128",
	"::1/128",
	"100::/64",
	"2001:db8::/32",
	"fc00::/7",
	"fe80::/10",
	"ff00::/8",
})

func mustParsePrefixes(cidrs []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

type Options struct {
	AllowHTTP                  bool
	AllowLoopbackForTest       bool
	MaxRedirects               int
	DisallowCrossHostRedirects bool
	Timeout                    time.Duration
	TLSConfig                  *tls.Config
	CookieJar                  http.CookieJar
}

func IsBlockedAddr(addr netip.Addr, opts Options) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap().WithZone("")
	if opts.AllowLoopbackForTest && addr.IsLoopback() {
		return false
	}
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return true
	}
	for _, pfx := range blockedPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func IsBlockedIP(ip net.IP, opts Options) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	return IsBlockedAddr(addr, opts)
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Unmap().IsLoopback()
	}
	return false
}

func ValidateURL(rawURL string, opts Options) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, errors.New("url is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, errors.New("url must contain a valid host")
	}
	switch scheme {
	case "https":
	case "http":
		if !opts.AllowHTTP && !(opts.AllowLoopbackForTest && isLoopbackHost(host)) {
			return nil, errors.New("https:// scheme is required")
		}
	default:
		return nil, fmt.Errorf("unsupported url scheme %q", u.Scheme)
	}

	lowerHost := strings.ToLower(strings.TrimSuffix(host, "."))
	if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") {
		if !opts.AllowLoopbackForTest {
			return nil, fmt.Errorf("host %q is blocked by SSRF policy", host)
		}
		return u, nil
	}
	if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
		if IsBlockedAddr(addr, opts) {
			return nil, fmt.Errorf("host %q is blocked by SSRF policy", host)
		}
	}
	return u, nil
}

func NewSafeDialer(opts Options) *net.Dialer {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control: func(_ string, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("invalid dial address: %w", err)
			}
			addr, err := netip.ParseAddr(host)
			if err != nil {
				return fmt.Errorf("invalid resolved ip %q", host)
			}
			if IsBlockedAddr(addr, opts) {
				return fmt.Errorf("connection to %q blocked by SSRF policy", host)
			}
			return nil
		},
	}
}

func NewSafeCheckRedirect(opts Options) func(req *http.Request, via []*http.Request) error {
	maxRedirects := opts.MaxRedirects
	if maxRedirects <= 0 {
		maxRedirects = DefaultMaxRedirects
	}
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			return fmt.Errorf("stopped after %d redirects", maxRedirects)
		}
		if _, err := ValidateURL(req.URL.String(), opts); err != nil {
			return fmt.Errorf("redirect blocked: %w", err)
		}
		if len(via) > 0 {
			for _, prev := range via {
				if strings.EqualFold(prev.URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
					return errors.New("redirect blocked: protocol downgrade from https to http")
				}
			}
			origHost := strings.ToLower(via[0].URL.Host)
			nextHost := strings.ToLower(req.URL.Host)
			if origHost != nextHost {
				if opts.DisallowCrossHostRedirects {
					return errors.New("redirect blocked: cross-host redirect disallowed")
				}
				req.Header.Del("Authorization")
				req.Header.Del("Cookie")
				req.Header.Del("X-API-Key")
				req.Header.Del("Proxy-Authorization")
				req.Header.Del("X-CSRF-Token")
			}
		}
		return nil
	}
}

func NewSafeTransport(opts Options) *http.Transport {
	dialer := NewSafeDialer(opts)
	tlsCfg := opts.TLSConfig
	if tlsCfg == nil {
		tlsCfg = &tls.Config{
			MinVersion: tls.VersionTLS12,
		}
	}
	return &http.Transport{
		DialContext:           dialer.DialContext,
		TLSClientConfig:       tlsCfg,
		MaxIdleConns:          10,
		MaxIdleConnsPerHost:   5,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
	}
}

func NewSafeHTTPClient(opts Options) *http.Client {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	return &http.Client{
		Transport:     NewSafeTransport(opts),
		Jar:           opts.CookieJar,
		Timeout:       timeout,
		CheckRedirect: NewSafeCheckRedirect(opts),
	}
}
