package mixgatefed

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestIsBlockedSSRFIP(t *testing.T) {
	tests := []struct {
		name string
		ip   string
		want bool
	}{
		{name: "loopback IPv4", ip: "127.0.0.1", want: true},
		{name: "loopback IPv6", ip: "::1", want: true},
		{name: "private IPv4", ip: "10.1.2.3", want: true},
		{name: "private IPv6", ip: "fd00::1", want: true},
		{name: "multicast", ip: "224.0.0.1", want: true},
		{name: "carrier-grade NAT", ip: "100.64.0.1", want: true},
		{name: "limited broadcast", ip: "255.255.255.255", want: true},
		{name: "link local", ip: "169.254.1.2", want: true},
		{name: "unspecified", ip: "0.0.0.0", want: true},
		{name: "public", ip: "1.1.1.1", want: false},
		{name: "nil", ip: "", want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var ip net.IP
			if tt.ip != "" {
				ip = net.ParseIP(tt.ip)
			}
			if got := IsBlockedSSRFIP(ip); got != tt.want {
				t.Fatalf("IsBlockedSSRFIP(%q) = %v, want %v", tt.ip, got, tt.want)
			}
		})
	}
}

func TestSSRFSafeDialerRejectsResolvedInternalAddresses(t *testing.T) {
	dialer := NewSSRFSafeDialer(0)
	for _, address := range []string{"127.0.0.1:443", "[::1]:443", "10.0.0.2:443", "224.0.0.1:443"} {
		if err := dialer.Control("tcp", address, nil); err == nil {
			t.Errorf("dialer allowed blocked address %q", address)
		}
	}
	if err := dialer.Control("tcp", "1.1.1.1:443", nil); err != nil {
		t.Fatalf("dialer rejected public address: %v", err)
	}
}

func TestNewClientDoesNotFollowRedirects(t *testing.T) {
	targetReached := make(chan struct{}, 1)
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		targetReached <- struct{}{}
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer source.Close()

	client, err := NewClient(Config{
		BaseURL:       "https://panel.example.com",
		FederationKey: "test-key",
		TLSMode:       "skip",
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	client.httpClient.Transport = http.DefaultTransport

	resp, err := client.httpClient.Get(source.URL)
	if err != nil {
		t.Fatalf("GET redirected endpoint: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusFound)
	}
	select {
	case <-targetReached:
		t.Fatal("redirect target should not be requested")
	default:
	}
}
