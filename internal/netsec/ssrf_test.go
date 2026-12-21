package netsec

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestIsBlockedAddrAndIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"127.255.255.254",
		"10.0.0.1",
		"172.16.0.1",
		"172.31.255.254",
		"192.168.1.1",
		"100.64.0.1",
		"100.127.255.254",
		"169.254.169.254",
		"224.0.0.1",
		"0.0.0.0",
		"0.1.2.3",
		"255.255.255.255",
		"192.0.2.1",
		"198.18.0.1",
		"198.51.100.1",
		"203.0.113.1",
		"::1",
		"::",
		"fc00::1",
		"fd12:3456::1",
		"fe80::1",
		"ff02::1",
		"2001:db8::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:10.0.0.1",
		"::ffff:192.168.1.10",
	}

	for _, raw := range blocked {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatalf("parse addr %q: %v", raw, err)
		}
		if !IsBlockedAddr(addr, Options{}) {
			t.Fatalf("expected %q to be blocked by SSRF policy", raw)
		}
		if ip := net.ParseIP(raw); ip != nil && !IsBlockedIP(ip, Options{}) {
			t.Fatalf("expected net.IP %q to be blocked by SSRF policy", raw)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"2606:4700:4700::1111",
	}
	for _, raw := range allowed {
		addr := netip.MustParseAddr(raw)
		if IsBlockedAddr(addr, Options{}) {
			t.Fatalf("expected public IP %q to be allowed", raw)
		}
	}
}

func TestValidateURLPolicies(t *testing.T) {
	badURLs := []string{
		"",
		"http://example.com",
		"http://127.0.0.1:8080",
		"https://127.0.0.1:8443",
		"https://localhost:8443",
		"https://sub.localhost:8443",
		"https://169.254.169.254/latest/meta-data/",
		"https://[::ffff:127.0.0.1]:8443",
		"https://[::ffff:169.254.169.254]/latest/meta-data/",
		"https://[fe80::1]:8443",
		"https://[fc00::1]:8443",
		"file:///etc/passwd",
		"gopher://127.0.0.1:6379/_INFO",
	}
	for _, u := range badURLs {
		if _, err := ValidateURL(u, Options{}); err == nil {
			t.Fatalf("expected ValidateURL(%q) to fail", u)
		}
	}

	if _, err := ValidateURL("https://panel.example.com:2053", Options{}); err != nil {
		t.Fatalf("expected valid https URL to pass, got %v", err)
	}
}

func TestSafeRedirectBlocksInternalAndStripsCredentials(t *testing.T) {
	internalTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer internalTarget.Close()

	check := NewSafeCheckRedirect(Options{})
	origReq, _ := http.NewRequest(http.MethodGet, "https://remote.example.com/start", nil)
	origReq.Header.Set("Authorization", "Bearer top-secret")
	origReq.Header.Set("Cookie", "sid=12345")
	origReq.Header.Set("X-API-Key", "mg_secret")

	internalReq, _ := http.NewRequest(http.MethodGet, "https://169.254.169.254/latest/meta-data/", nil)
	if err := check(internalReq, []*http.Request{origReq}); err == nil {
		t.Fatal("expected redirect to internal metadata IP to be blocked")
	}

	downgradeReq, _ := http.NewRequest(http.MethodGet, "http://remote.example.com/downgrade", nil)
	if err := check(downgradeReq, []*http.Request{origReq}); err == nil {
		t.Fatal("expected https -> http downgrade redirect to be blocked")
	}

	crossHostReq, _ := http.NewRequest(http.MethodGet, "https://other.example.com/next", nil)
	crossHostReq.Header.Set("Authorization", "Bearer top-secret")
	crossHostReq.Header.Set("Cookie", "sid=12345")
	crossHostReq.Header.Set("X-API-Key", "mg_secret")
	if err := check(crossHostReq, []*http.Request{origReq}); err != nil {
		t.Fatalf("expected cross-host https redirect to pass when DisallowCrossHostRedirects=false, got %v", err)
	}
	if crossHostReq.Header.Get("Authorization") != "" || crossHostReq.Header.Get("Cookie") != "" || crossHostReq.Header.Get("X-API-Key") != "" {
		t.Fatalf("expected sensitive headers stripped on cross-host redirect, got %v", crossHostReq.Header)
	}

	strictCheck := NewSafeCheckRedirect(Options{DisallowCrossHostRedirects: true})
	crossHostReq2, _ := http.NewRequest(http.MethodGet, "https://other.example.com/next", nil)
	if err := strictCheck(crossHostReq2, []*http.Request{origReq}); err == nil {
		t.Fatal("expected cross-host redirect to be blocked when DisallowCrossHostRedirects=true")
	}

	sameHostReq, _ := http.NewRequest(http.MethodGet, "https://remote.example.com/hop4", nil)
	if err := check(sameHostReq, []*http.Request{origReq, origReq, origReq}); err == nil {
		t.Fatal("expected redirect chain exceeding max redirects (3) to be blocked")
	}
}
