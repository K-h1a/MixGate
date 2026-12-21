package xray

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"time"

	"mixgate/internal/agenthub"
)

func BuildStatsQueryArgs(apiPort int, reset bool) []string {
	args := []string{
		"api",
		"statsquery",
		fmt.Sprintf("--server=127.0.0.1:%d", apiPort),
		"-pattern",
		"user>>>",
	}
	if reset {
		args = append(args, "-reset")
	}
	return args
}

func BuildStatsOnlineIPArgs(apiPort int, email string) []string {
	return []string{
		"api",
		"statsonlineiplist",
		fmt.Sprintf("--server=127.0.0.1:%d", apiPort),
		"-name",
		fmt.Sprintf("user>>>%s>>>online", email),
	}
}

func BuildStatsOnlineArgs(apiPort int, email string) []string {
	return []string{
		"api",
		"statsonline",
		fmt.Sprintf("--server=127.0.0.1:%d", apiPort),
		"-name",
		fmt.Sprintf("user>>>%s>>>online", email),
	}
}

func ParseStatsOnlineCountJSON(raw []byte) int {
	var parsed struct {
		Stat struct {
			Name  string `json:"name"`
			Value int    `json:"value"`
		} `json:"stat"`
		Value int `json:"value"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return 0
	}
	if parsed.Stat.Value > 0 {
		return parsed.Stat.Value
	}
	if parsed.Value > 0 {
		return parsed.Value
	}
	return 0
}

func ParseStatsQueryJSON(raw []byte, index map[string]clientMeta) map[int64]*agenthub.PeerTrafficStat {
	var parsed struct {
		Stat []struct {
			Name  string `json:"name"`
			Value int64  `json:"value"`
		} `json:"stat"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil
	}

	agg := make(map[int64]*agenthub.PeerTrafficStat)
	for _, item := range parsed.Stat {
		parts := strings.Split(item.Name, ">>>")
		if len(parts) != 4 || parts[0] != "user" || parts[2] != "traffic" {
			continue
		}
		meta, ok := index[parts[1]]
		if !ok {
			continue
		}
		val := item.Value
		if val < 0 {
			val = 0
		}
		st, exists := agg[meta.ClientID]
		if !exists {
			st = &agenthub.PeerTrafficStat{
				ClientID:   meta.ClientID,
				InboundID:  meta.InboundID,
				Identifier: parts[1],
				IsDelta:    true,
			}
			agg[meta.ClientID] = st
		}
		switch parts[3] {
		case "downlink":
			st.RxBytes += val
		case "uplink":
			st.TxBytes += val
		}
		if val > 0 {
			st.Online = true
		}
	}
	return agg
}

func ParseOnlineIPListJSON(raw []byte) []string {
	var parsed struct {
		Name string           `json:"name"`
		IPs  map[string]int64 `json:"ips"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || len(parsed.IPs) == 0 {
		return nil
	}
	out := make([]string, 0, len(parsed.IPs))
	for ip := range parsed.IPs {
		trimmed := strings.TrimSpace(ip)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	sort.Strings(out)
	return out
}

func (m *Manager) CollectStats() []agenthub.PeerTrafficStat {
	m.mu.Lock()
	indexCopy := make(map[string]clientMeta, len(m.clientIndex))
	for k, v := range m.clientIndex {
		indexCopy[k] = v
	}
	apiPort := m.apiPort
	binName := m.binaryPath
	running := m.running
	m.mu.Unlock()

	if !running || len(indexCopy) == 0 {
		return nil
	}
	binPath, err := exec.LookPath(binName)
	if err != nil {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, binPath, BuildStatsQueryArgs(apiPort, true)...).Output()
	if err != nil {
		return nil
	}

	agg := ParseStatsQueryJSON(out, indexCopy)
	if agg == nil {
		agg = make(map[int64]*agenthub.PeerTrafficStat)
	}

	for email, meta := range indexCopy {
		ipCtx, ipCancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		ipOut, ipErr := exec.CommandContext(ipCtx, binPath, BuildStatsOnlineIPArgs(apiPort, email)...).Output()
		ipCancel()
		var ips []string
		onlineCount := 0
		if ipErr == nil {
			ips = ParseOnlineIPListJSON(ipOut)
			onlineCount = len(ips)
		}
		if onlineCount == 0 {
			cntCtx, cntCancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
			cntOut, cntErr := exec.CommandContext(cntCtx, binPath, BuildStatsOnlineArgs(apiPort, email)...).Output()
			cntCancel()
			if cntErr == nil {
				onlineCount = ParseStatsOnlineCountJSON(cntOut)
			}
		}
		if len(ips) == 0 && onlineCount == 0 {
			continue
		}
		st, exists := agg[meta.ClientID]
		if !exists {
			st = &agenthub.PeerTrafficStat{
				ClientID:   meta.ClientID,
				InboundID:  meta.InboundID,
				Identifier: email,
				IsDelta:    true,
			}
			agg[meta.ClientID] = st
		}
		st.Online = true
		if len(ips) > 0 {
			st.OnlineIPs = mergeUniqueStrings(st.OnlineIPs, ips)
		}
		if len(st.OnlineIPs) > st.OnlineDeviceCount {
			st.OnlineDeviceCount = len(st.OnlineIPs)
		}
		if onlineCount > st.OnlineDeviceCount {
			st.OnlineDeviceCount = onlineCount
		}
		if st.EndpointIP == "" && len(st.OnlineIPs) > 0 {
			st.EndpointIP = st.OnlineIPs[0]
		}
	}

	res := make([]agenthub.PeerTrafficStat, 0, len(agg))
	for _, s := range agg {
		res = append(res, *s)
	}
	return res
}

func mergeUniqueStrings(base, extra []string) []string {
	seen := make(map[string]struct{}, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	for _, s := range base {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	for _, s := range extra {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
