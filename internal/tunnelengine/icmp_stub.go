//go:build !linux

package tunnelengine

import (
	"context"
	"errors"

	"mixgate/internal/agenthub"
)

func startICMPTunnel(parent context.Context, cfg agenthub.SyncTunnelItem, stats *tunnelRuntimeStats) (tunnelRunner, error) {
	return nil, errors.New("icmp tunnel requires Linux with root / CAP_NET_RAW privileges")
}
