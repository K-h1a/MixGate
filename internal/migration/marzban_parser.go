package migration

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"mixgate/internal/database"
	"mixgate/internal/integrations/mixgatefed"
	"mixgate/internal/nodeagent/xray"

	_ "modernc.org/sqlite"
)

func ParseMarzbanSQLite(ctx context.Context, dbPath, sourceLabel string) (*ParseResult, error) {
	if sourceLabel == "" {
		sourceLabel = SourceMarzban
	}
	dsn := fmt.Sprintf("file:%s?mode=ro&_pragma=busy_timeout(3000)", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open %s sqlite: %w", sourceLabel, err)
	}
	defer db.Close()

	res := &ParseResult{
		SourcePanel: sourceLabel,
		Inbounds:    make([]MigratedInbound, 0),
		Clients:     make([]MigratedClient, 0),
		Warnings:    make([]string, 0),
	}

	userCols := sqliteTableColumns(ctx, db, "users")
	if len(userCols) == 0 {
		return nil, errors.New("users table not found in uploaded SQLite database")
	}

	inbByProto := make(map[string]MigratedInbound)
	if len(sqliteTableColumns(ctx, db, "inbounds")) > 0 {
		inbCols := sqliteTableColumns(ctx, db, "inbounds")
		portCol := "0"
		if inbCols["port"] {
			portCol = "COALESCE(port, 0)"
		}
		protoCol := "'vless'"
		if inbCols["protocol"] {
			protoCol = "COALESCE(protocol, 'vless')"
		}
		tagCol := "''"
		if inbCols["tag"] {
			tagCol = "COALESCE(tag, '')"
		}
		q := fmt.Sprintf("SELECT %s, %s, %s FROM inbounds", tagCol, protoCol, portCol)
		if rows, qErr := db.QueryContext(ctx, q); qErr == nil {
			idx := 1
			for rows.Next() {
				var tag, proto string
				var port int
				if rows.Scan(&tag, &proto, &port) == nil {
					p := normalizeProtocol(proto)
					eng, engErr := database.EngineForProtocol(p)
					if engErr != nil {
						continue
					}
					if strings.TrimSpace(tag) == "" {
						tag = fmt.Sprintf("%s-%s-%d", sourceLabel, p, idx)
					}
					if port <= 0 {
						port = defaultPortForProto(p, idx)
					}
					inb := MigratedInbound{
						SourceID:     tag,
						Tag:          tag,
						Protocol:     p,
						Engine:       eng,
						ListenPort:   port,
						SettingsJSON: defaultXraySettingsForProto(p),
						Enabled:      true,
					}
					res.Inbounds = append(res.Inbounds, inb)
					if _, exists := inbByProto[p]; !exists {
						inbByProto[p] = inb
					}
					idx++
				}
			}
			_ = rows.Close()
		}
	}

	proxiesByUserID := make(map[int64][]MigratedClientInbound)
	if proxyCols := sqliteTableColumns(ctx, db, "proxies"); len(proxyCols) > 0 {
		pRows, pErr := db.QueryContext(ctx, "SELECT user_id, COALESCE(type, ''), COALESCE(settings, '{}') FROM proxies")
		if pErr == nil {
			for pRows.Next() {
				var uid int64
				var pType, pSettings string
				if pRows.Scan(&uid, &pType, &pSettings) == nil {
					proto := normalizeProtocol(pType)
					var m map[string]any
					_ = json.Unmarshal([]byte(pSettings), &m)
					ci := MigratedClientInbound{
						Protocol: proto,
						UUID:     stringField(m, "id", "uuid"),
						Password: stringField(m, "password"),
						Flow:     stringField(m, "flow"),
					}
					ci.ConfigJSON = buildMigratedClientInboundConfig(ci)
					proxiesByUserID[uid] = append(proxiesByUserID[uid], ci)
				}
			}
			_ = pRows.Close()
		}
	}

	selCols := []string{"id", "COALESCE(username, '')"}
	addOpt := func(col, expr string) {
		if userCols[col] {
			selCols = append(selCols, expr)
		} else {
			selCols = append(selCols, "''")
		}
	}
	addOptInt := func(col string) {
		if userCols[col] {
			selCols = append(selCols, fmt.Sprintf("COALESCE(%s, 0)", col))
		} else {
			selCols = append(selCols, "0")
		}
	}
	addOpt("status", "COALESCE(status, 'active')")
	addOptInt("used_traffic")
	addOptInt("data_limit")
	addOptInt("expire")
	addOptInt("on_hold_expire_duration")
	addOpt("note", "COALESCE(note, '')")
	switch {
	case userCols["subscription_token"]:
		selCols = append(selCols, "COALESCE(subscription_token, '')")
	case userCols["sub_token"]:
		selCols = append(selCols, "COALESCE(sub_token, '')")
	case userCols["key"]:
		selCols = append(selCols, "COALESCE(key, '')")
	default:
		selCols = append(selCols, "''")
	}
	addOpt("proxy_settings", "COALESCE(proxy_settings, '{}')")

	uQuery := "SELECT " + strings.Join(selCols, ", ") + " FROM users ORDER BY id ASC"
	uRows, err := db.QueryContext(ctx, uQuery)
	if err != nil {
		return nil, fmt.Errorf("query %s users: %w", sourceLabel, err)
	}
	defer uRows.Close()

	ensureProtoInbound := func(proto string) MigratedInbound {
		if existing, ok := inbByProto[proto]; ok {
			return existing
		}
		eng, engErr := database.EngineForProtocol(proto)
		if engErr != nil {
			proto = "vless"
			eng = "xray"
		}
		tag := fmt.Sprintf("%s-%s", sourceLabel, proto)
		inb := MigratedInbound{
			SourceID:     tag,
			Tag:          tag,
			Protocol:     proto,
			Engine:       eng,
			ListenPort:   defaultPortForProto(proto, len(res.Inbounds)+1),
			SettingsJSON: defaultXraySettingsForProto(proto),
			Enabled:      true,
		}
		res.Inbounds = append(res.Inbounds, inb)
		inbByProto[proto] = inb
		return inb
	}

	for uRows.Next() {
		var uid int64
		var username, status, note, subToken, proxySettingsRaw string
		var usedTraffic, dataLimit, expireUnix, onHoldDur int64
		if err := uRows.Scan(&uid, &username, &status, &usedTraffic, &dataLimit, &expireUnix, &onHoldDur, &note, &subToken, &proxySettingsRaw); err != nil {
			return nil, fmt.Errorf("scan %s user: %w", sourceLabel, err)
		}
		username = strings.TrimSpace(username)
		if username == "" {
			continue
		}
		inbBindings := proxiesByUserID[uid]
		if len(inbBindings) == 0 && strings.TrimSpace(proxySettingsRaw) != "" && proxySettingsRaw != "{}" {
			inbBindings = parseMarzbanProxyMap(proxySettingsRaw)
		}
		for i := range inbBindings {
			targetInb := ensureProtoInbound(inbBindings[i].Protocol)
			inbBindings[i].SourceInboundID = targetInb.SourceID
			inbBindings[i].SourceInboundTag = targetInb.Tag
		}

		statusLow := strings.ToLower(strings.TrimSpace(status))
		enabled := statusLow == "" || statusLow == "active" || statusLow == "on_hold"
		onHold := statusLow == "on_hold"
		var expiry *time.Time
		if expireUnix > 0 {
			if expireUnix > 1_000_000_000_000 {
				t := time.UnixMilli(expireUnix).UTC()
				expiry = &t
			} else {
				t := time.Unix(expireUnix, 0).UTC()
				expiry = &t
			}
		}

		res.Clients = append(res.Clients, MigratedClient{
			Username:          username,
			SubToken:          extractTokenTail(subToken),
			TrafficLimitBytes: dataLimit,
			TrafficUsedBytes:  usedTraffic,
			ExpiryTime:        expiry,
			OnHold:            onHold,
			OnHoldDurationSec: onHoldDur,
			MaxDevices:        1,
			Enabled:           enabled,
			Note:              strings.TrimSpace(note),
			Inbounds:          inbBindings,
		})
	}
	computeStats(res, 0)
	return res, nil
}

type marzbanUserJSON struct {
	Username             string                    `json:"username"`
	Status               string                    `json:"status"`
	UsedTraffic          int64                     `json:"used_traffic"`
	DataLimit            int64                     `json:"data_limit"`
	Expire               any                       `json:"expire"`
	OnHoldExpireDuration int64                     `json:"on_hold_expire_duration"`
	Note                 string                    `json:"note"`
	SubToken             string                    `json:"sub_token"`
	SubscriptionURL      string                    `json:"subscription_url"`
	Proxies              map[string]map[string]any `json:"proxies"`
	ProxySettings        map[string]map[string]any `json:"proxy_settings"`
	Inbounds             map[string][]string       `json:"inbounds"`
}

func ParseMarzbanJSON(raw []byte, sourceLabel string) (*ParseResult, error) {
	if sourceLabel == "" {
		sourceLabel = SourceMarzban
	}
	res := &ParseResult{
		SourcePanel: sourceLabel,
		Inbounds:    make([]MigratedInbound, 0),
		Clients:     make([]MigratedClient, 0),
		Warnings:    make([]string, 0),
	}

	var envelope struct {
		Users    []marzbanUserJSON           `json:"users"`
		Inbounds map[string][]map[string]any `json:"inbounds"`
	}
	var users []marzbanUserJSON
	if err := json.Unmarshal(raw, &envelope); err == nil && (len(envelope.Users) > 0 || len(envelope.Inbounds) > 0) {
		users = envelope.Users
		for proto, list := range envelope.Inbounds {
			p := normalizeProtocol(proto)
			eng, engErr := database.EngineForProtocol(p)
			if engErr != nil {
				continue
			}
			for idx, item := range list {
				tag := stringField(item, "tag")
				if tag == "" {
					tag = fmt.Sprintf("%s-%s-%d", sourceLabel, p, idx+1)
				}
				port := intField(item, "port")
				if port <= 0 {
					port = defaultPortForProto(p, len(res.Inbounds)+1)
				}
				res.Inbounds = append(res.Inbounds, MigratedInbound{
					SourceID:     tag,
					Tag:          tag,
					Protocol:     p,
					Engine:       eng,
					ListenPort:   port,
					SettingsJSON: defaultXraySettingsForProto(p),
					Enabled:      true,
				})
			}
		}
	} else if err := json.Unmarshal(raw, &users); err != nil {
		return nil, fmt.Errorf("parse %s JSON: %w", sourceLabel, err)
	}

	populateMarzbanUsers(res, users, sourceLabel)
	computeStats(res, 0)
	return res, nil
}

func FetchMarzbanLiveAPI(ctx context.Context, baseURL, username, password string, insecureTLS bool, sourceLabel string) (*ParseResult, error) {
	if sourceLabel == "" {
		sourceLabel = SourceMarzban
	}
	cleanBase, err := ValidateLiveMigrationBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	if username == "" || password == "" {
		return nil, errors.New("base_url, username, and password are required")
	}
	if insecureTLS {
		return nil, errors.New("insecure TLS is not permitted for live migration")
	}

	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
			DialContext: mixgatefed.NewSSRFSafeDialer(10 * time.Second).DialContext,
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return fetchMarzbanLiveAPIWithClient(ctx, cleanBase, username, password, sourceLabel, client)
}

func ValidateLiveMigrationBaseURL(rawBaseURL string) (string, error) {
	cleanBase := strings.TrimRight(strings.TrimSpace(rawBaseURL), "/")
	if cleanBase == "" {
		return "", errors.New("base_url is required")
	}
	parsedBase, err := url.Parse(cleanBase)
	if err != nil || parsedBase.User != nil || parsedBase.Fragment != "" || parsedBase.RawQuery != "" {
		return "", errors.New("invalid live migration base_url")
	}
	if strings.ToLower(parsedBase.Scheme) != "https" {
		return "", errors.New("live migration requires an HTTPS base_url")
	}
	if err := mixgatefed.ValidateRemotePanelURL(cleanBase); err != nil {
		return "", err
	}
	return cleanBase, nil
}

func fetchMarzbanLiveAPIWithClient(ctx context.Context, cleanBase, username, password, sourceLabel string, client *http.Client) (*ParseResult, error) {
	form := url.Values{}
	form.Set("username", username)
	form.Set("password", password)
	tokenReq, err := http.NewRequestWithContext(ctx, http.MethodPost, cleanBase+"/api/admin/token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenResp, err := client.Do(tokenReq)
	if err != nil {
		return nil, fmt.Errorf("authenticate %s API: %w", sourceLabel, err)
	}
	defer tokenResp.Body.Close()
	tokenBody, _ := io.ReadAll(io.LimitReader(tokenResp.Body, 1<<20))
	if tokenResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s login failed (%d): %s", sourceLabel, tokenResp.StatusCode, strings.TrimSpace(string(tokenBody)))
	}
	var tokenData struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(tokenBody, &tokenData); err != nil || tokenData.AccessToken == "" {
		return nil, fmt.Errorf("%s token response missing access_token", sourceLabel)
	}

	res := &ParseResult{
		SourcePanel: sourceLabel,
		Inbounds:    make([]MigratedInbound, 0),
		Clients:     make([]MigratedClient, 0),
		Warnings:    make([]string, 0),
	}

	authGet := func(path string) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, cleanBase+path, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tokenData.AccessToken)
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("GET %s failed (%d)", path, resp.StatusCode)
		}
		return body, nil
	}

	if inbBody, err := authGet("/api/inbounds"); err == nil {
		var inbMap map[string][]map[string]any
		if json.Unmarshal(inbBody, &inbMap) == nil {
			for proto, list := range inbMap {
				p := normalizeProtocol(proto)
				eng, engErr := database.EngineForProtocol(p)
				if engErr != nil {
					continue
				}
				for idx, item := range list {
					tag := stringField(item, "tag")
					if tag == "" {
						tag = fmt.Sprintf("%s-%s-%d", sourceLabel, p, idx+1)
					}
					port := intField(item, "port")
					if port <= 0 {
						port = defaultPortForProto(p, len(res.Inbounds)+1)
					}
					res.Inbounds = append(res.Inbounds, MigratedInbound{
						SourceID:     tag,
						Tag:          tag,
						Protocol:     p,
						Engine:       eng,
						ListenPort:   port,
						SettingsJSON: defaultXraySettingsForProto(p),
						Enabled:      true,
					})
				}
			}
		}
	}

	allUsers := make([]marzbanUserJSON, 0)
	offset := 0
	const pageSize = 100
	for page := 0; page < 200; page++ {
		body, err := authGet(fmt.Sprintf("/api/users?offset=%d&limit=%d", offset, pageSize))
		if err != nil {
			return nil, err
		}
		var pageResp struct {
			Users []marzbanUserJSON `json:"users"`
			Total int               `json:"total"`
		}
		if err := json.Unmarshal(body, &pageResp); err != nil {
			return nil, fmt.Errorf("decode %s users page: %w", sourceLabel, err)
		}
		allUsers = append(allUsers, pageResp.Users...)
		if len(pageResp.Users) < pageSize || (pageResp.Total > 0 && len(allUsers) >= pageResp.Total) {
			break
		}
		offset += len(pageResp.Users)
	}

	populateMarzbanUsers(res, allUsers, sourceLabel)
	computeStats(res, 0)
	return res, nil
}

func populateMarzbanUsers(res *ParseResult, users []marzbanUserJSON, sourceLabel string) {
	inbByProto := make(map[string]MigratedInbound)
	inbByTag := make(map[string]MigratedInbound)
	for _, inb := range res.Inbounds {
		inbByTag[inb.Tag] = inb
		if _, ok := inbByProto[inb.Protocol]; !ok {
			inbByProto[inb.Protocol] = inb
		}
	}
	ensureProto := func(proto string) MigratedInbound {
		if existing, ok := inbByProto[proto]; ok {
			return existing
		}
		eng, engErr := database.EngineForProtocol(proto)
		if engErr != nil {
			proto = "vless"
			eng = "xray"
		}
		tag := fmt.Sprintf("%s-%s", sourceLabel, proto)
		inb := MigratedInbound{
			SourceID:     tag,
			Tag:          tag,
			Protocol:     proto,
			Engine:       eng,
			ListenPort:   defaultPortForProto(proto, len(res.Inbounds)+1),
			SettingsJSON: defaultXraySettingsForProto(proto),
			Enabled:      true,
		}
		res.Inbounds = append(res.Inbounds, inb)
		inbByProto[proto] = inb
		inbByTag[tag] = inb
		return inb
	}

	for _, u := range users {
		name := strings.TrimSpace(u.Username)
		if name == "" {
			continue
		}
		proxies := u.Proxies
		if len(proxies) == 0 {
			proxies = u.ProxySettings
		}
		bindings := make([]MigratedClientInbound, 0, len(proxies))
		for rawProto, cfgMap := range proxies {
			proto := normalizeProtocol(rawProto)
			tags := u.Inbounds[rawProto]
			if len(tags) == 0 {
				target := ensureProto(proto)
				tags = []string{target.Tag}
			}
			for _, t := range tags {
				target, ok := inbByTag[t]
				if !ok {
					target = ensureProto(proto)
				}
				ci := MigratedClientInbound{
					SourceInboundID:  target.SourceID,
					SourceInboundTag: target.Tag,
					Protocol:         proto,
					UUID:             stringField(cfgMap, "id", "uuid"),
					Password:         stringField(cfgMap, "password"),
					Flow:             stringField(cfgMap, "flow"),
				}
				ci.ConfigJSON = buildMigratedClientInboundConfig(ci)
				bindings = append(bindings, ci)
			}
		}

		subTok := strings.TrimSpace(u.SubToken)
		if subTok == "" && strings.TrimSpace(u.SubscriptionURL) != "" {
			subTok = extractTokenTail(u.SubscriptionURL)
		}

		statusLow := strings.ToLower(strings.TrimSpace(u.Status))
		enabled := statusLow == "" || statusLow == "active" || statusLow == "on_hold"
		onHold := statusLow == "on_hold"
		expiry := parseFlexibleExpire(u.Expire)

		res.Clients = append(res.Clients, MigratedClient{
			Username:          name,
			SubToken:          subTok,
			TrafficLimitBytes: u.DataLimit,
			TrafficUsedBytes:  u.UsedTraffic,
			ExpiryTime:        expiry,
			OnHold:            onHold,
			OnHoldDurationSec: u.OnHoldExpireDuration,
			MaxDevices:        1,
			Enabled:           enabled,
			Note:              strings.TrimSpace(u.Note),
			Inbounds:          bindings,
		})
	}
}

func parseMarzbanProxyMap(raw string) []MigratedClientInbound {
	var m map[string]map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil
	}
	out := make([]MigratedClientInbound, 0, len(m))
	for k, cfg := range m {
		proto := normalizeProtocol(k)
		ci := MigratedClientInbound{
			Protocol: proto,
			UUID:     stringField(cfg, "id", "uuid"),
			Password: stringField(cfg, "password"),
			Flow:     stringField(cfg, "flow"),
		}
		ci.ConfigJSON = buildMigratedClientInboundConfig(ci)
		out = append(out, ci)
	}
	return out
}

func sqliteTableColumns(ctx context.Context, db *sql.DB, table string) map[string]bool {
	cols := make(map[string]bool)
	rows, err := db.QueryContext(ctx, fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return cols
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notNull, pk int
		var name, ctype string
		var dflt sql.NullString
		if rows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk) == nil {
			cols[strings.ToLower(name)] = true
		}
	}
	return cols
}

func extractTokenTail(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if idx := strings.LastIndex(s, "/"); idx >= 0 {
		s = s[idx+1:]
	}
	if q := strings.IndexAny(s, "?#"); q >= 0 {
		s = s[:q]
	}
	return strings.TrimSpace(s)
}

func parseFlexibleExpire(val any) *time.Time {
	switch t := val.(type) {
	case float64:
		if t <= 0 {
			return nil
		}
		sec := int64(t)
		if sec > 1_000_000_000_000 {
			tm := time.UnixMilli(sec).UTC()
			return &tm
		}
		tm := time.Unix(sec, 0).UTC()
		return &tm
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return nil
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05", "2006-01-02"} {
			if tm, err := time.Parse(layout, s); err == nil {
				u := tm.UTC()
				return &u
			}
		}
	}
	return nil
}

func stringField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func intField(m map[string]any, key string) int {
	if v, ok := m[key]; ok {
		switch t := v.(type) {
		case float64:
			return int(t)
		case int:
			return t
		}
	}
	return 0
}

func defaultPortForProto(proto string, offset int) int {
	base := 20000
	switch proto {
	case "vless":
		base = 20443
	case "vmess":
		base = 20880
	case "trojan":
		base = 20843
	case "shadowsocks":
		base = 20838
	case "hysteria2":
		base = 20943
	}
	return base + offset
}

func defaultXraySettingsForProto(proto string) string {
	var s xray.InboundSettings
	s.Stream.Network = "raw"
	s.Stream.Security = "none"
	if proto == "vless" {
		s.Decryption = "none"
	} else if proto == "shadowsocks" {
		s.SSMethod = "2022-blake3-aes-128-gcm"
		s.SSNetwork = "tcp,udp"
	}
	raw, _ := json.Marshal(s)
	return string(raw)
}
