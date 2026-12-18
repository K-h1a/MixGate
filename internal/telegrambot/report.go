package telegrambot

import (
	"context"
	"fmt"
	"html"
	"strconv"
	"strings"
	"time"

	"mixgate/internal/database"
	"mixgate/internal/models"
)

func FormatBytes(n int64) string {
	if n < 0 {
		n = 0
	}
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func statusIcon(online bool) string {
	if online {
		return "🟢"
	}
	return "🔴"
}

func BuildReport(ctx context.Context, store *database.Store, now time.Time) (string, int64, error) {
	nodes, err := store.ListNodes(ctx)
	if err != nil {
		return "", 0, err
	}
	panels, err := store.ListNodePanels(ctx)
	if err != nil {
		return "", 0, err
	}
	tunnels, err := store.ListTunnels(ctx, 0)
	if err != nil {
		return "", 0, err
	}
	totalUsers, onlineUsers, _, _, err := store.GetDashboardTotals(ctx, 0)
	if err != nil {
		return "", 0, err
	}
	stats, err := store.ReportStatsSince(ctx, now.Add(-24*time.Hour))
	if err != nil {
		return "", 0, err
	}

	var snapshotTotal int64 = -1
	if raw := store.GetSettingOrDefault(ctx, keyTrafficSnapshot, ""); raw != "" {
		if v, perr := strconv.ParseInt(raw, 10, 64); perr == nil {
			snapshotTotal = v
		}
	}
	traffic24h := stats.TotalTraffic
	if snapshotTotal >= 0 && stats.TotalTraffic >= snapshotTotal {
		traffic24h = stats.TotalTraffic - snapshotTotal
	}

	var b strings.Builder
	fmt.Fprintf(&b, "📊 <b>MixGate Daily Report</b>\n<i>%s</i>\n\n", html.EscapeString(now.UTC().Format("2006-01-02 15:04 UTC")))

	mixOnline, mixTotal, mixelOnline, mixelTotal := 0, 0, 0, 0
	for _, n := range nodes {
		if n.NodeRole == models.NodeRoleMixel {
			mixelTotal++
			if n.Status == "online" {
				mixelOnline++
			}
			continue
		}
		mixTotal++
		if n.Status == "online" {
			mixOnline++
		}
	}
	panelOnline := 0
	for _, p := range panels {
		if p.Status == models.PanelStatusOnline {
			panelOnline++
		}
	}
	totalNodes := len(nodes) + len(panels)
	onlineNodes := mixOnline + mixelOnline + panelOnline
	fmt.Fprintf(&b, "🖥 <b>Nodes</b>: %d/%d online (%d offline)\n", onlineNodes, totalNodes, totalNodes-onlineNodes)
	fmt.Fprintf(&b, "• node_mix: %d/%d\n• mixel: %d/%d\n• node_panels: %d/%d\n", mixOnline, mixTotal, mixelOnline, mixelTotal, panelOnline, len(panels))
	for _, n := range nodes {
		fmt.Fprintf(&b, "%s <code>%s</code> — CPU %.0f%% · RAM %.0f%% · Load ↓%s/s ↑%s/s\n",
			statusIcon(n.Status == "online"), html.EscapeString(n.Name), n.CPUUsage, n.RAMUsage, FormatBytes(n.NetRxRate), FormatBytes(n.NetTxRate))
	}
	for _, p := range panels {
		fmt.Fprintf(&b, "%s <code>%s</code> — CPU %.0f%% · RAM %.0f%% · Online %d\n",
			statusIcon(p.Status == models.PanelStatusOnline), html.EscapeString(p.Name), p.CPUUsage, p.RAMUsage, p.OnlineClients)
	}

	fmt.Fprintf(&b, "\n👥 <b>Users</b>: %d total · %d online\n", totalUsers, onlineUsers)
	fmt.Fprintf(&b, "• New (24h): %d\n• Expired (24h): %d\n• Deleted (24h): %d\n", stats.NewClients, stats.ExpiredClients, stats.DeletedClients)

	fmt.Fprintf(&b, "\n📈 <b>Traffic</b>\n• Total: %s\n• Last 24h: %s\n", FormatBytes(stats.TotalTraffic), FormatBytes(traffic24h))

	up, degraded, down := 0, 0, 0
	var rttSum float64
	rttCount := 0
	for _, t := range tunnels {
		if !t.Enabled {
			continue
		}
		switch t.Status {
		case "up":
			up++
			rttSum += t.LatencyMs
			rttCount++
		case "degraded":
			degraded++
			rttSum += t.LatencyMs
			rttCount++
		default:
			down++
		}
	}
	avgRTT := 0.0
	if rttCount > 0 {
		avgRTT = rttSum / float64(rttCount)
	}
	fmt.Fprintf(&b, "\n🔗 <b>Tunnels</b>: ✅ Up %d · ⚠️ Degraded %d · ❌ Down %d · Avg RTT %.1f ms\n", up, degraded, down, avgRTT)
	return b.String(), stats.TotalTraffic, nil
}
