package netprobe

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"
)

type OutboundProbeResult struct {
	Reachable bool   `json:"reachable"`
	PingMs    int    `json:"ping_ms"`
	Error     string `json:"error,omitempty"`
}

func ProbeOutboundEndpoint(ctx context.Context, protocol, endpoint string, timeout time.Duration) OutboundProbeResult {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return OutboundProbeResult{Reachable: false, Error: "empty outbound endpoint"}
	}
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	if _, _, err := net.SplitHostPort(endpoint); err != nil {
		return OutboundProbeResult{Reachable: false, Error: "invalid host:port endpoint"}
	}

	proto := strings.ToLower(strings.TrimSpace(protocol))
	dialer := &net.Dialer{Timeout: timeout}
	start := time.Now()

	switch proto {
	case "wireguard", "warp":
		host, port, err := net.SplitHostPort(endpoint)
		if err != nil {
			return OutboundProbeResult{Reachable: false, Error: err.Error()}
		}
		resolveCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		ips, err := net.DefaultResolver.LookupIPAddr(resolveCtx, host)
		if err != nil || len(ips) == 0 {
			if err == nil {
				err = errors.New("no IP addresses resolved")
			}
			return OutboundProbeResult{Reachable: false, Error: err.Error()}
		}
		target := net.JoinHostPort(ips[0].IP.String(), port)
		conn, err := dialer.DialContext(resolveCtx, "udp", target)
		if err != nil {
			return OutboundProbeResult{Reachable: false, Error: err.Error()}
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(400 * time.Millisecond))
		_, writeErr := conn.Write([]byte{0x00})
		if writeErr != nil {
			return OutboundProbeResult{Reachable: false, Error: writeErr.Error()}
		}
		elapsed := int(time.Since(start).Milliseconds())
		if elapsed < 1 {
			elapsed = 1
		}
		return OutboundProbeResult{Reachable: true, PingMs: elapsed}

	default:
		dialCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		conn, err := dialer.DialContext(dialCtx, "tcp", endpoint)
		if err != nil {
			return OutboundProbeResult{Reachable: false, Error: err.Error()}
		}
		_ = conn.Close()
		elapsed := int(time.Since(start).Milliseconds())
		if elapsed < 1 {
			elapsed = 1
		}
		return OutboundProbeResult{Reachable: true, PingMs: elapsed}
	}
}
