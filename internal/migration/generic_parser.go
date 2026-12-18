package migration

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"mixgate/internal/database"
)

func ParseHiddifyJSON(raw []byte) (*ParseResult, error) {
	type hiddifyUser struct {
		UUID           string  `json:"uuid"`
		Name           string  `json:"name"`
		UsageLimitGB   float64 `json:"usage_limit_GB"`
		CurrentUsageGB float64 `json:"current_usage_GB"`
		PackageDays    int     `json:"package_days"`
		StartDate      string  `json:"start_date"`
		Enable         *bool   `json:"enable"`
		Comment        string  `json:"comment"`
	}
	var wrap struct {
		Users []hiddifyUser `json:"users"`
	}
	var users []hiddifyUser
	if err := json.Unmarshal(raw, &wrap); err == nil && len(wrap.Users) > 0 {
		users = wrap.Users
	} else if err := json.Unmarshal(raw, &users); err != nil {
		return nil, fmt.Errorf("parse Hiddify JSON: %w", err)
	}

	res := &ParseResult{
		SourcePanel: SourceHiddify,
		Inbounds: []MigratedInbound{
			{
				SourceID:     "hiddify-vless",
				Tag:          "hiddify-vless",
				Protocol:     "vless",
				Engine:       "xray",
				ListenPort:   20443,
				SettingsJSON: defaultXraySettingsForProto("vless"),
				Enabled:      true,
			},
		},
		Clients:  make([]MigratedClient, 0, len(users)),
		Warnings: make([]string, 0),
	}

	for idx, u := range users {
		name := strings.TrimSpace(u.Name)
		if name == "" {
			name = fmt.Sprintf("hiddify-user-%d", idx+1)
		}
		enabled := true
		if u.Enable != nil {
			enabled = *u.Enable
		}
		var expiry *time.Time
		var onHold bool
		var onHoldSec int64
		if u.PackageDays > 0 {
			if strings.TrimSpace(u.StartDate) != "" {
				if st := parseFlexibleExpire(u.StartDate); st != nil {
					exp := st.Add(time.Duration(u.PackageDays) * 24 * time.Hour)
					expiry = &exp
				}
			} else {
				onHold = true
				onHoldSec = int64(u.PackageDays) * 86400
			}
		}
		ci := MigratedClientInbound{
			SourceInboundID:  "hiddify-vless",
			SourceInboundTag: "hiddify-vless",
			Protocol:         "vless",
			UUID:             strings.TrimSpace(u.UUID),
		}
		ci.ConfigJSON = buildMigratedClientInboundConfig(ci)
		res.Clients = append(res.Clients, MigratedClient{
			Username:          name,
			SubToken:          strings.TrimSpace(u.UUID),
			TrafficLimitBytes: int64(u.UsageLimitGB * 1024 * 1024 * 1024),
			TrafficUsedBytes:  int64(u.CurrentUsageGB * 1024 * 1024 * 1024),
			ExpiryTime:        expiry,
			OnHold:            onHold,
			OnHoldDurationSec: onHoldSec,
			MaxDevices:        1,
			Enabled:           enabled,
			Note:              strings.TrimSpace(u.Comment),
			Inbounds:          []MigratedClientInbound{ci},
		})
	}
	computeStats(res, 0)
	return res, nil
}

func ParseGenericJSONOrCSV(raw []byte) (*ParseResult, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty import file")
	}
	if trimmed[0] == '{' || trimmed[0] == '[' {
		return parseGenericJSON(trimmed)
	}
	return parseGenericCSV(trimmed)
}

func parseGenericJSON(raw []byte) (*ParseResult, error) {
	var mixDoc struct {
		Inbounds []struct {
			ID           any    `json:"id"`
			Tag          string `json:"tag"`
			Protocol     string `json:"protocol"`
			ListenPort   int    `json:"listen_port"`
			SettingsJSON string `json:"settings_json"`
			Enabled      *bool  `json:"enabled"`
		} `json:"inbounds"`
		Clients []map[string]any `json:"clients"`
	}
	if err := json.Unmarshal(raw, &mixDoc); err == nil && (len(mixDoc.Clients) > 0 || len(mixDoc.Inbounds) > 0) {
		res := &ParseResult{
			SourcePanel: SourceGeneric,
			Inbounds:    make([]MigratedInbound, 0, len(mixDoc.Inbounds)),
			Clients:     make([]MigratedClient, 0, len(mixDoc.Clients)),
			Warnings:    make([]string, 0),
		}
		for idx, inb := range mixDoc.Inbounds {
			p := normalizeProtocol(inb.Protocol)
			eng, engErr := database.EngineForProtocol(p)
			if engErr != nil {
				continue
			}
			en := true
			if inb.Enabled != nil {
				en = *inb.Enabled
			}
			sid := fmt.Sprintf("%v", inb.ID)
			if sid == "" || sid == "<nil>" {
				sid = inb.Tag
			}
			port := inb.ListenPort
			if port <= 0 {
				port = defaultPortForProto(p, idx+1)
			}
			setJSON := inb.SettingsJSON
			if strings.TrimSpace(setJSON) == "" {
				setJSON = defaultXraySettingsForProto(p)
			}
			res.Inbounds = append(res.Inbounds, MigratedInbound{
				SourceID:     sid,
				Tag:          inb.Tag,
				Protocol:     p,
				Engine:       eng,
				ListenPort:   port,
				SettingsJSON: setJSON,
				Enabled:      en,
			})
		}
		for idx, item := range mixDoc.Clients {
			res.Clients = append(res.Clients, parseGenericClientMap(item, idx+1))
		}
		computeStats(res, 0)
		return res, nil
	}

	var list []map[string]any
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("invalid generic JSON format: %w", err)
	}
	res := &ParseResult{
		SourcePanel: SourceGeneric,
		Inbounds:    make([]MigratedInbound, 0),
		Clients:     make([]MigratedClient, 0, len(list)),
		Warnings:    make([]string, 0),
	}
	for idx, item := range list {
		res.Clients = append(res.Clients, parseGenericClientMap(item, idx+1))
	}
	computeStats(res, 0)
	return res, nil
}

func parseGenericClientMap(m map[string]any, idx int) MigratedClient {
	name := stringField(m, "email_or_name", "username", "email", "name")
	if name == "" {
		name = fmt.Sprintf("imported-client-%d", idx)
	}
	limitBytes := int64Field(m, "traffic_limit_bytes", "data_limit")
	if limitBytes == 0 {
		if gb := floatField(m, "traffic_limit_gb", "limit_gb"); gb > 0 {
			limitBytes = int64(gb * 1024 * 1024 * 1024)
		}
	}
	usedBytes := int64Field(m, "traffic_used_bytes", "used_traffic")
	if usedBytes == 0 {
		if gb := floatField(m, "traffic_used_gb", "used_gb"); gb > 0 {
			usedBytes = int64(gb * 1024 * 1024 * 1024)
		}
	}
	enabled := true
	if v, ok := m["enabled"].(bool); ok {
		enabled = v
	}
	maxDev := intField(m, "max_devices")
	if maxDev <= 0 {
		maxDev = 1
	}
	var expiry *time.Time
	for _, k := range []string{"expiry_time", "expiry_date", "expire"} {
		if v, ok := m[k]; ok {
			if t := parseFlexibleExpire(v); t != nil {
				expiry = t
				break
			}
		}
	}
	proto := normalizeProtocol(stringField(m, "protocol"))
	if proto == "" {
		proto = "vless"
	}
	var inbs []MigratedClientInbound
	if uid, pwd := stringField(m, "uuid", "id"), stringField(m, "password"); uid != "" || pwd != "" {
		ci := MigratedClientInbound{
			Protocol: proto,
			UUID:     uid,
			Password: pwd,
			Flow:     stringField(m, "flow"),
		}
		ci.ConfigJSON = buildMigratedClientInboundConfig(ci)
		inbs = append(inbs, ci)
	}
	return MigratedClient{
		Username:          name,
		SubToken:          stringField(m, "sub_token", "subId"),
		TrafficLimitBytes: limitBytes,
		TrafficUsedBytes:  usedBytes,
		ExpiryTime:        expiry,
		MaxDevices:        maxDev,
		Enabled:           enabled,
		Note:              stringField(m, "note", "comment"),
		Inbounds:          inbs,
	}
}

func parseGenericCSV(raw []byte) (*ParseResult, error) {
	reader := csv.NewReader(bytes.NewReader(raw))
	reader.FieldsPerRecord = -1
	header, err := reader.Read()
	if err != nil {
		return nil, fmt.Errorf("read CSV header: %w", err)
	}
	colIdx := make(map[string]int, len(header))
	for i, h := range header {
		colIdx[strings.ToLower(strings.TrimSpace(h))] = i
	}
	getCol := func(row []string, names ...string) string {
		for _, n := range names {
			if idx, ok := colIdx[n]; ok && idx < len(row) {
				if v := strings.TrimSpace(row[idx]); v != "" {
					return v
				}
			}
		}
		return ""
	}

	res := &ParseResult{
		SourcePanel: SourceGeneric,
		Inbounds:    make([]MigratedInbound, 0),
		Clients:     make([]MigratedClient, 0),
		Warnings:    make([]string, 0),
	}

	rowNum := 0
	for {
		rec, rErr := reader.Read()
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("CSV row %d skipped: %v", rowNum+2, rErr))
			continue
		}
		rowNum++
		name := getCol(rec, "name", "email", "username", "email_or_name")
		if name == "" {
			continue
		}
		limitGB, _ := strconv.ParseFloat(getCol(rec, "traffic_limit_gb", "limit_gb"), 64)
		usedGB, _ := strconv.ParseFloat(getCol(rec, "traffic_used_gb", "used_gb"), 64)
		enabled := true
		if enStr := strings.ToLower(getCol(rec, "enabled", "status")); enStr == "false" || enStr == "0" || enStr == "disabled" {
			enabled = false
		}
		expiry := parseFlexibleExpire(getCol(rec, "expiry_date", "expiry_time", "expire"))
		proto := normalizeProtocol(getCol(rec, "protocol"))
		if proto == "" {
			proto = "vless"
		}
		var inbs []MigratedClientInbound
		uid := getCol(rec, "uuid", "id")
		pwd := getCol(rec, "password")
		if uid != "" || pwd != "" {
			ci := MigratedClientInbound{
				Protocol: proto,
				UUID:     uid,
				Password: pwd,
				Flow:     getCol(rec, "flow"),
			}
			ci.ConfigJSON = buildMigratedClientInboundConfig(ci)
			inbs = append(inbs, ci)
		}
		res.Clients = append(res.Clients, MigratedClient{
			Username:          name,
			SubToken:          getCol(rec, "sub_token", "sub_id"),
			TrafficLimitBytes: int64(limitGB * 1024 * 1024 * 1024),
			TrafficUsedBytes:  int64(usedGB * 1024 * 1024 * 1024),
			ExpiryTime:        expiry,
			MaxDevices:        1,
			Enabled:           enabled,
			Note:              getCol(rec, "note", "comment"),
			Inbounds:          inbs,
		})
	}
	computeStats(res, 0)
	return res, nil
}

func int64Field(m map[string]any, keys ...string) int64 {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if f, ok := v.(float64); ok && f > 0 {
				return int64(f)
			}
		}
	}
	return 0
}

func floatField(m map[string]any, keys ...string) float64 {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if f, ok := v.(float64); ok && f > 0 {
				return f
			}
		}
	}
	return 0
}
