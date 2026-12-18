package migration

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"mixgate/internal/database"
	"mixgate/internal/integrations/threexui"
	"mixgate/internal/nodeagent/xray"

	_ "modernc.org/sqlite"
)

type rawThreeXUIInbound struct {
	ID             int64
	Tag            string
	Remark         string
	Protocol       string
	Port           int
	Enable         bool
	Settings       string
	StreamSettings string
	Sniffing       string
}

type rawThreeXUITraffic struct {
	InboundID  int64
	Enable     bool
	Email      string
	Up         int64
	Down       int64
	ExpiryTime int64
	Total      int64
}

func Parse3xUISQLite(ctx context.Context, dbPath string) (*ParseResult, error) {
	dsn := fmt.Sprintf("file:%s?mode=ro&_pragma=busy_timeout(3000)", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open 3x-ui sqlite: %w", err)
	}
	defer db.Close()

	inbRows, err := db.QueryContext(ctx, `
		SELECT id, COALESCE(tag, ''), COALESCE(remark, ''), COALESCE(protocol, ''),
		       COALESCE(port, 0), COALESCE(enable, 1), COALESCE(settings, '{}'),
		       COALESCE(stream_settings, '{}'), COALESCE(sniffing, '{}')
		FROM inbounds
		ORDER BY id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("query 3x-ui inbounds: %w", err)
	}
	defer inbRows.Close()

	inbounds := make([]rawThreeXUIInbound, 0)
	for inbRows.Next() {
		var r rawThreeXUIInbound
		var enInt int
		if err := inbRows.Scan(&r.ID, &r.Tag, &r.Remark, &r.Protocol, &r.Port, &enInt, &r.Settings, &r.StreamSettings, &r.Sniffing); err != nil {
			return nil, fmt.Errorf("scan 3x-ui inbound: %w", err)
		}
		r.Enable = enInt != 0
		inbounds = append(inbounds, r)
	}
	_ = inbRows.Close()

	traffics := make([]rawThreeXUITraffic, 0)
	tRows, tErr := db.QueryContext(ctx, `
		SELECT COALESCE(inbound_id, 0), COALESCE(enable, 1), COALESCE(email, ''),
		       COALESCE(up, 0), COALESCE(down, 0), COALESCE(expiry_time, 0), COALESCE(total, 0)
		FROM client_traffics
	`)
	if tErr == nil {
		defer tRows.Close()
		for tRows.Next() {
			var tr rawThreeXUITraffic
			var enInt int
			if scanErr := tRows.Scan(&tr.InboundID, &enInt, &tr.Email, &tr.Up, &tr.Down, &tr.ExpiryTime, &tr.Total); scanErr == nil {
				tr.Enable = enInt != 0
				traffics = append(traffics, tr)
			}
		}
		_ = tRows.Close()
	}

	return build3xUIParseResult(inbounds, traffics), nil
}

func Parse3xUILiveInbounds(inbounds []threexui.Inbound) *ParseResult {
	rawInbs := make([]rawThreeXUIInbound, 0, len(inbounds))
	rawStats := make([]rawThreeXUITraffic, 0)
	for _, inb := range inbounds {
		rawInbs = append(rawInbs, rawThreeXUIInbound{
			ID:             inb.ID,
			Tag:            inb.Tag,
			Remark:         inb.Remark,
			Protocol:       inb.Protocol,
			Port:           inb.Port,
			Enable:         inb.Enable,
			Settings:       inb.Settings,
			StreamSettings: inb.StreamSettings,
			Sniffing:       inb.Sniffing,
		})
		for _, cs := range inb.ClientStats {
			rawStats = append(rawStats, rawThreeXUITraffic{
				InboundID:  inb.ID,
				Enable:     cs.Enable,
				Email:      cs.Email,
				Up:         cs.Up,
				Down:       cs.Down,
				ExpiryTime: cs.ExpiryTime,
				Total:      cs.Total,
			})
		}
	}
	return build3xUIParseResult(rawInbs, rawStats)
}

func build3xUIParseResult(rawInbs []rawThreeXUIInbound, rawStats []rawThreeXUITraffic) *ParseResult {
	res := &ParseResult{
		SourcePanel: Source3xUI,
		Inbounds:    make([]MigratedInbound, 0, len(rawInbs)),
		Clients:     make([]MigratedClient, 0),
		Warnings:    make([]string, 0),
	}

	trafficByKey := make(map[string]rawThreeXUITraffic, len(rawStats))
	trafficByEmail := make(map[string]rawThreeXUITraffic, len(rawStats))
	matchedTrafficKeys := make(map[string]bool)
	for _, tr := range rawStats {
		em := strings.ToLower(strings.TrimSpace(tr.Email))
		if em == "" {
			continue
		}
		key := fmt.Sprintf("%d|%s", tr.InboundID, em)
		trafficByKey[key] = tr
		if _, exists := trafficByEmail[em]; !exists {
			trafficByEmail[em] = tr
		}
	}

	clientIndex := make(map[string]int)

	for _, r := range rawInbs {
		proto := normalizeProtocol(r.Protocol)
		engine, engErr := database.EngineForProtocol(proto)
		if engErr != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("skipped unsupported inbound #%d (%s): protocol %q", r.ID, r.Remark, r.Protocol))
			continue
		}

		tag := strings.TrimSpace(r.Remark)
		if tag == "" {
			tag = strings.TrimSpace(r.Tag)
		}
		if tag == "" {
			tag = fmt.Sprintf("xui-%s-%d", proto, r.Port)
		}

		convertedSettings := convert3xUISettings(proto, r.Settings, r.StreamSettings, r.Sniffing)
		srcID := strconv.FormatInt(r.ID, 10)
		res.Inbounds = append(res.Inbounds, MigratedInbound{
			SourceID:     srcID,
			Tag:          tag,
			Protocol:     proto,
			Engine:       engine,
			ListenPort:   r.Port,
			SettingsJSON: convertedSettings,
			Enabled:      r.Enable,
		})

		var parsedSettings struct {
			Clients []struct {
				ID         string `json:"id"`
				Password   string `json:"password"`
				Flow       string `json:"flow"`
				Email      string `json:"email"`
				LimitIP    int    `json:"limitIp"`
				TotalGB    int64  `json:"totalGB"`
				ExpiryTime int64  `json:"expiryTime"`
				Enable     *bool  `json:"enable"`
				SubID      string `json:"subId"`
				Comment    string `json:"comment"`
			} `json:"clients"`
		}
		_ = json.Unmarshal([]byte(r.Settings), &parsedSettings)

		for idx, c := range parsedSettings.Clients {
			name := strings.TrimSpace(c.Email)
			if name == "" {
				if c.ID != "" {
					name = fmt.Sprintf("client-%s", c.ID[:minInt(8, len(c.ID))])
				} else {
					name = fmt.Sprintf("xui-%d-user-%d", r.ID, idx+1)
				}
			}
			emKey := strings.ToLower(name)
			statKey := fmt.Sprintf("%d|%s", r.ID, emKey)
			stat, hasStat := trafficByKey[statKey]
			if hasStat {
				matchedTrafficKeys[statKey] = true
			} else if fallback, ok := trafficByEmail[emKey]; ok {
				stat = fallback
				hasStat = true
				matchedTrafficKeys[fmt.Sprintf("%d|%s", fallback.InboundID, emKey)] = true
			}

			enabled := true
			if c.Enable != nil {
				enabled = *c.Enable
			}
			if hasStat && !stat.Enable {
				enabled = false
			}

			limitBytes := c.TotalGB
			if hasStat && stat.Total > limitBytes {
				limitBytes = stat.Total
			}
			usedBytes := int64(0)
			if hasStat {
				usedBytes = stat.Up + stat.Down
				if usedBytes < 0 {
					usedBytes = 0
				}
			}

			expMs := c.ExpiryTime
			if expMs == 0 && hasStat && stat.ExpiryTime != 0 {
				expMs = stat.ExpiryTime
			}
			var expiryTime *time.Time
			var onHold bool
			var onHoldDurSec int64
			if expMs > 0 {
				t := time.UnixMilli(expMs).UTC()
				expiryTime = &t
			} else if expMs < 0 {
				onHold = true
				onHoldDurSec = (-expMs) / 1000
			}

			maxDev := c.LimitIP
			if maxDev <= 0 {
				maxDev = 1
			}
			if maxDev > 10 {
				maxDev = 10
			}

			ci := MigratedClientInbound{
				SourceInboundID:  srcID,
				SourceInboundTag: tag,
				Protocol:         proto,
				UUID:             strings.TrimSpace(c.ID),
				Password:         strings.TrimSpace(c.Password),
				Flow:             strings.TrimSpace(c.Flow),
			}
			ci.ConfigJSON = buildMigratedClientInboundConfig(ci)

			if existingIdx, ok := clientIndex[emKey]; ok {
				existing := &res.Clients[existingIdx]
				existing.Inbounds = append(existing.Inbounds, ci)
				existing.TrafficUsedBytes += usedBytes
				if limitBytes > existing.TrafficLimitBytes {
					existing.TrafficLimitBytes = limitBytes
				}
				if existing.SubToken == "" && strings.TrimSpace(c.SubID) != "" {
					existing.SubToken = strings.TrimSpace(c.SubID)
				}
			} else {
				clientIndex[emKey] = len(res.Clients)
				res.Clients = append(res.Clients, MigratedClient{
					Username:          name,
					SubToken:          strings.TrimSpace(c.SubID),
					TrafficLimitBytes: limitBytes,
					TrafficUsedBytes:  usedBytes,
					ExpiryTime:        expiryTime,
					OnHold:            onHold,
					OnHoldDurationSec: onHoldDurSec,
					MaxDevices:        maxDev,
					Enabled:           enabled,
					Note:              strings.TrimSpace(c.Comment),
					Inbounds:          []MigratedClientInbound{ci},
				})
			}
		}
	}

	orphaned := 0
	for key := range trafficByKey {
		if !matchedTrafficKeys[key] {
			orphaned++
		}
	}
	if orphaned > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("ignored %d orphaned client_traffics row(s) with no matching inbound client", orphaned))
	}
	computeStats(res, orphaned)
	return res
}

func convert3xUISettings(proto, settingsRaw, streamRaw, sniffingRaw string) string {
	var inbSet xray.InboundSettings
	var protoMap map[string]any
	_ = json.Unmarshal([]byte(settingsRaw), &protoMap)
	if v, ok := protoMap["decryption"].(string); ok && v != "" {
		inbSet.Decryption = v
	}
	if v, ok := protoMap["method"].(string); ok && v != "" {
		inbSet.SSMethod = v
	}
	if v, ok := protoMap["password"].(string); ok && v != "" {
		inbSet.SSPassword = v
	}
	if v, ok := protoMap["network"].(string); ok && v != "" {
		inbSet.SSNetwork = v
	}

	var streamMap map[string]any
	if err := json.Unmarshal([]byte(streamRaw), &streamMap); err == nil && len(streamMap) > 0 {
		if netType, ok := streamMap["network"].(string); ok {
			inbSet.Stream.Network = xray.NormalizeNetwork(netType)
		}
		if sec, ok := streamMap["security"].(string); ok {
			inbSet.Stream.Security = xray.NormalizeSecurity(sec)
		}
		if ws, ok := streamMap["wsSettings"].(map[string]any); ok {
			if p, ok := ws["path"].(string); ok {
				inbSet.Stream.WS.Path = p
			}
			if h, ok := ws["host"].(string); ok {
				inbSet.Stream.WS.Host = h
			}
			if hdrs, ok := ws["headers"].(map[string]any); ok {
				if h, ok := hdrs["Host"].(string); ok && inbSet.Stream.WS.Host == "" {
					inbSet.Stream.WS.Host = h
				}
			}
		}
		if gr, ok := streamMap["grpcSettings"].(map[string]any); ok {
			if sn, ok := gr["serviceName"].(string); ok {
				inbSet.Stream.GRPC.ServiceName = sn
			}
			if auth, ok := gr["authority"].(string); ok {
				inbSet.Stream.GRPC.Authority = auth
			}
			if mm, ok := gr["multiMode"].(bool); ok {
				inbSet.Stream.GRPC.MultiMode = mm
			}
		}
		if xh, ok := streamMap["xhttpSettings"].(map[string]any); ok {
			if p, ok := xh["path"].(string); ok {
				inbSet.Stream.XHTTP.Path = p
			}
			if h, ok := xh["host"].(string); ok {
				inbSet.Stream.XHTTP.Host = h
			}
			if m, ok := xh["mode"].(string); ok {
				inbSet.Stream.XHTTP.Mode = m
			}
		}
		if hu, ok := streamMap["httpupgradeSettings"].(map[string]any); ok {
			if p, ok := hu["path"].(string); ok {
				inbSet.Stream.HTTPUpgrade.Path = p
			}
			if h, ok := hu["host"].(string); ok {
				inbSet.Stream.HTTPUpgrade.Host = h
			}
		}
		if realObj, ok := streamMap["realitySettings"].(map[string]any); ok {
			if dest, ok := realObj["dest"].(string); ok {
				inbSet.Stream.Reality.Dest = dest
			}
			if target, ok := realObj["target"].(string); ok && inbSet.Stream.Reality.Dest == "" {
				inbSet.Stream.Reality.Dest = target
			}
			if pk, ok := realObj["privateKey"].(string); ok {
				inbSet.Stream.Reality.PrivateKey = pk
			}
			if sniList, ok := realObj["serverNames"].([]any); ok {
				for _, s := range sniList {
					if str, ok := s.(string); ok && str != "" {
						inbSet.Stream.Reality.ServerNames = append(inbSet.Stream.Reality.ServerNames, str)
					}
				}
			}
			if sids, ok := realObj["shortIds"].([]any); ok {
				for _, s := range sids {
					if str, ok := s.(string); ok {
						inbSet.Stream.Reality.ShortIds = append(inbSet.Stream.Reality.ShortIds, str)
					}
				}
			}
			if inner, ok := realObj["settings"].(map[string]any); ok {
				if pbk, ok := inner["publicKey"].(string); ok {
					inbSet.Stream.Reality.PublicKey = pbk
				}
				if fp, ok := inner["fingerprint"].(string); ok {
					inbSet.Stream.Reality.Fingerprint = fp
				}
				if spx, ok := inner["spiderX"].(string); ok {
					inbSet.Stream.Reality.SpiderX = spx
				}
			}
			if inbSet.Stream.Reality.PublicKey == "" && inbSet.Stream.Reality.PrivateKey != "" {
				if derived, err := xray.DeriveRealityPublicKey(inbSet.Stream.Reality.PrivateKey); err == nil {
					inbSet.Stream.Reality.PublicKey = derived
				}
			}
		}
		if tlsObj, ok := streamMap["tlsSettings"].(map[string]any); ok {
			if sn, ok := tlsObj["serverName"].(string); ok {
				inbSet.Stream.TLS.ServerName = sn
			}
			if alpnList, ok := tlsObj["alpn"].([]any); ok {
				for _, a := range alpnList {
					if str, ok := a.(string); ok && str != "" {
						inbSet.Stream.TLS.ALPN = append(inbSet.Stream.TLS.ALPN, str)
					}
				}
			}
			if certs, ok := tlsObj["certificates"].([]any); ok && len(certs) > 0 {
				if first, ok := certs[0].(map[string]any); ok {
					if cf, ok := first["certificateFile"].(string); ok {
						inbSet.Stream.TLS.CertFile = cf
					}
					if kf, ok := first["keyFile"].(string); ok {
						inbSet.Stream.TLS.KeyFile = kf
					}
				}
			}
		}
	}

	var sniffMap map[string]any
	if err := json.Unmarshal([]byte(sniffingRaw), &sniffMap); err == nil {
		if en, ok := sniffMap["enabled"].(bool); ok {
			inbSet.Sniffing.Enabled = en
		}
	}
	if inbSet.Stream.Network == "" {
		inbSet.Stream.Network = "raw"
	}
	if inbSet.Stream.Security == "" {
		inbSet.Stream.Security = "none"
	}
	if proto == "vless" && inbSet.Decryption == "" {
		inbSet.Decryption = "none"
	}
	out, _ := json.Marshal(inbSet)
	return string(out)
}

func buildMigratedClientInboundConfig(ci MigratedClientInbound) string {
	switch ci.Protocol {
	case "vless", "vmess":
		raw, _ := json.Marshal(xray.ClientConfig{
			UUID: ci.UUID,
			Flow: ci.Flow,
		})
		return string(raw)
	case "trojan", "shadowsocks", "hysteria2":
		raw, _ := json.Marshal(xray.ClientConfig{
			Password: ci.Password,
		})
		return string(raw)
	default:
		if ci.ConfigJSON != "" {
			return ci.ConfigJSON
		}
		return "{}"
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
