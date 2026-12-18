package migration

import (
	"strings"
	"time"
)

const (
	Source3xUI       = "3xui"
	SourceMarzban    = "marzban"
	SourcePasarGuard = "pasarguard"
	SourceHiddify    = "hiddify"
	SourceGeneric    = "generic"

	PolicySkip      = "skip"
	PolicyMerge     = "merge"
	PolicyOverwrite = "overwrite"

	ModeInboundsAndClients = "inbounds_and_clients"
	ModeClientsOnly        = "clients_only"
)

type MigratedInbound struct {
	SourceID     string   `json:"source_id"`
	Tag          string   `json:"tag"`
	Protocol     string   `json:"protocol"`
	Engine       string   `json:"engine"`
	ListenPort   int      `json:"listen_port"`
	SettingsJSON string   `json:"settings_json"`
	Enabled      bool     `json:"enabled"`
	Warnings     []string `json:"warnings,omitempty"`
}

type MigratedClientInbound struct {
	SourceInboundID  string `json:"source_inbound_id"`
	SourceInboundTag string `json:"source_inbound_tag"`
	Protocol         string `json:"protocol"`
	UUID             string `json:"uuid,omitempty"`
	Password         string `json:"password,omitempty"`
	Flow             string `json:"flow,omitempty"`
	WGPrivateKey     string `json:"wg_private_key,omitempty"`
	WGPublicKey      string `json:"wg_public_key,omitempty"`
	WGIP             string `json:"wg_ip,omitempty"`
	ConfigJSON       string `json:"config_json,omitempty"`
}

type MigratedClient struct {
	Username          string                  `json:"username"`
	SubToken          string                  `json:"sub_token,omitempty"`
	TrafficLimitBytes int64                   `json:"traffic_limit_bytes"`
	TrafficUsedBytes  int64                   `json:"traffic_used_bytes"`
	ExpiryTime        *time.Time              `json:"expiry_time,omitempty"`
	OnHold            bool                    `json:"on_hold"`
	OnHoldDurationSec int64                   `json:"on_hold_duration_sec"`
	MaxDevices        int                     `json:"max_devices"`
	Enabled           bool                    `json:"enabled"`
	Note              string                  `json:"note,omitempty"`
	Inbounds          []MigratedClientInbound `json:"inbounds"`
}

type ParseStats struct {
	InboundCount         int   `json:"inbound_count"`
	ClientCount          int   `json:"client_count"`
	ActiveClientCount    int   `json:"active_client_count"`
	OrphanedTrafficRows  int   `json:"orphaned_traffic_rows"`
	TotalTrafficBytes    int64 `json:"total_traffic_bytes"`
}

type ParseResult struct {
	SourcePanel string            `json:"source_panel"`
	Inbounds    []MigratedInbound `json:"inbounds"`
	Clients     []MigratedClient  `json:"clients"`
	Warnings    []string          `json:"warnings"`
	Stats       ParseStats        `json:"stats"`
}

type ExecuteOptions struct {
	AdminID          int64
	TargetNodeIDs    []int64
	ImportMode       string
	TargetInboundIDs []int64
	ConflictPolicy   string
	GroupID          *int64
	CreateGroupName  string
}

type ExecuteReport struct {
	InboundsCreated int      `json:"inbounds_created"`
	InboundsSkipped int      `json:"inbounds_skipped"`
	ClientsImported int      `json:"clients_imported"`
	ClientsMerged   int      `json:"clients_merged"`
	ClientsOverwritten int   `json:"clients_overwritten"`
	ClientsSkipped  int      `json:"clients_skipped"`
	GroupID         *int64   `json:"group_id,omitempty"`
	GroupName       string   `json:"group_name,omitempty"`
	AffectedNodeIDs []int64  `json:"affected_node_ids"`
	Errors          []string `json:"errors"`
}

func normalizeProtocol(proto string) string {
	p := strings.ToLower(strings.TrimSpace(proto))
	switch p {
	case "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "wireguard", "amneziawg", "socks5", "http", "dokodemo", "mtproto":
		return p
	case "ss":
		return "shadowsocks"
	case "socks":
		return "socks5"
	case "dokodemo-door":
		return "dokodemo"
	default:
		return p
	}
}

func computeStats(res *ParseResult, orphaned int) {
	active := 0
	var totalBytes int64
	for _, c := range res.Clients {
		if c.Enabled {
			active++
		}
		totalBytes += c.TrafficUsedBytes
	}
	res.Stats = ParseStats{
		InboundCount:        len(res.Inbounds),
		ClientCount:         len(res.Clients),
		ActiveClientCount:   active,
		OrphanedTrafficRows: orphaned,
		TotalTrafficBytes:   totalBytes,
	}
	if res.Warnings == nil {
		res.Warnings = []string{}
	}
}
