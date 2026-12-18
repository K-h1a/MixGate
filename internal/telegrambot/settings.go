package telegrambot

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"mixgate/internal/database"
)

const (
	DefaultAPIBaseURL = "https://api.telegram.org"

	keyEnabled        = "tg_enabled"
	keyBotToken       = "tg_bot_token"
	keyChatIDs        = "tg_chat_ids"
	keyAPIBaseURL     = "tg_api_base_url"
	keyDailyEnabled   = "tg_daily_report_enabled"
	keyDailyTime      = "tg_daily_report_time"
	keyDailyTimezone  = "tg_daily_report_timezone"
	keyBackupEnabled  = "tg_backup_enabled"
	keyBackupInterval = "tg_backup_interval_hours"
	keyAlertsNodes    = "tg_alerts_node_status"
	keyAlertsTunnels  = "tg_alerts_tunnel_status"
	keyAlertsSecurity = "tg_alerts_security_ban"
	keyAlertsClients  = "tg_alerts_client_limits"

	KeyBackupPassphrase = "backup_passphrase"
	keyLastReportDate   = "tg_last_report_date"
	keyLastBackupAt     = "tg_last_backup_at"
	keyTrafficSnapshot  = "tg_traffic_snapshot"
)

type Settings struct {
	Enabled             bool     `json:"tg_enabled"`
	BotToken            string   `json:"tg_bot_token,omitempty"`
	HasBotToken         bool     `json:"has_bot_token"`
	ChatIDs             []string `json:"tg_chat_ids"`
	APIBaseURL          string   `json:"tg_api_base_url"`
	DailyReportEnabled  bool     `json:"tg_daily_report_enabled"`
	DailyReportTime     string   `json:"tg_daily_report_time"`
	DailyReportTimezone string   `json:"tg_daily_report_timezone"`
	BackupEnabled       bool     `json:"tg_backup_enabled"`
	BackupIntervalHours int      `json:"tg_backup_interval_hours"`
	AutoBackupEnabled   bool     `json:"tg_auto_backup_enabled"`
	BackupTime          string   `json:"tg_backup_time"`
	BackupTimezone      string   `json:"tg_backup_timezone"`
	AlertsNodeStatus    bool     `json:"tg_alerts_node_status"`
	AlertsTunnelStatus  bool     `json:"tg_alerts_tunnel_status"`
	AlertsSecurityBan   bool     `json:"tg_alerts_security_ban"`
	AlertsClientLimits  bool     `json:"tg_alerts_client_limits"`
}

func boolSetting(ctx context.Context, store *database.Store, key string, fallback bool) bool {
	raw := strings.TrimSpace(store.GetSettingOrDefault(ctx, key, ""))
	if raw == "" {
		return fallback
	}
	return raw == "true" || raw == "1"
}

func parseChatIDs(raw string) []string {
	out := make([]string, 0)
	seen := map[string]bool{}
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ';' || r == '\n' || r == ' ' }) {
		id := strings.TrimSpace(part)
		if id != "" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func Load(ctx context.Context, store *database.Store) Settings {
	interval, err := strconv.Atoi(store.GetSettingOrDefault(ctx, keyBackupInterval, "24"))
	if err != nil || interval <= 0 {
		interval = 24
	}
	token := store.GetSettingOrDefault(ctx, keyBotToken, "")
	chatIDs := parseChatIDs(store.GetSettingOrDefault(ctx, keyChatIDs, ""))
	base := strings.TrimRight(strings.TrimSpace(store.GetSettingOrDefault(ctx, keyAPIBaseURL, "")), "/")
	if base == "" {
		base = DefaultAPIBaseURL
	}

	autoBackupDefault := token != "" && len(chatIDs) > 0
	autoBackupRaw := strings.TrimSpace(store.GetSettingOrDefault(ctx, keyAutoBackupEnabled, ""))
	legacyBackupEnabled := boolSetting(ctx, store, keyBackupEnabled, false)
	autoBackupEnabled := autoBackupDefault
	if autoBackupRaw != "" {
		autoBackupEnabled = autoBackupRaw == "true" || autoBackupRaw == "1"
	} else if legacyBackupEnabled {
		autoBackupEnabled = true
	}

	backupTime := strings.TrimSpace(store.GetSettingOrDefault(ctx, keyBackupTime, DefaultBackupTime))
	if backupTime == "" {
		backupTime = DefaultBackupTime
	}
	backupTZ := strings.TrimSpace(store.GetSettingOrDefault(ctx, keyBackupTimezone, DefaultBackupTimezone))
	if backupTZ == "" {
		backupTZ = DefaultBackupTimezone
	}

	return Settings{
		Enabled:             boolSetting(ctx, store, keyEnabled, false),
		BotToken:            token,
		HasBotToken:         token != "",
		ChatIDs:             chatIDs,
		APIBaseURL:          base,
		DailyReportEnabled:  boolSetting(ctx, store, keyDailyEnabled, false),
		DailyReportTime:     store.GetSettingOrDefault(ctx, keyDailyTime, "09:00"),
		DailyReportTimezone: store.GetSettingOrDefault(ctx, keyDailyTimezone, "Asia/Tehran"),
		BackupEnabled:       legacyBackupEnabled || autoBackupEnabled,
		BackupIntervalHours: interval,
		AutoBackupEnabled:   autoBackupEnabled,
		BackupTime:          backupTime,
		BackupTimezone:      backupTZ,
		AlertsNodeStatus:    boolSetting(ctx, store, keyAlertsNodes, true),
		AlertsTunnelStatus:  boolSetting(ctx, store, keyAlertsTunnels, true),
		AlertsSecurityBan:   boolSetting(ctx, store, keyAlertsSecurity, true),
		AlertsClientLimits:  boolSetting(ctx, store, keyAlertsClients, true),
	}
}

func ParseTimezone(raw string) (*time.Location, error) {
	return resolveTimezoneLocation(raw)
}

func parseOffsetTimezone(raw string) (*time.Location, error) {
	v := strings.TrimSpace(raw)
	sign := 1
	switch v[0] {
	case '+':
		v = v[1:]
	case '-':
		sign = -1
		v = v[1:]
	default:
		return nil, fmt.Errorf("timezone must be UTC, an IANA name, or an offset like +03:30")
	}
	parts := strings.Split(v, ":")
	hours, err := strconv.Atoi(parts[0])
	if err != nil || hours < 0 || hours > 14 {
		return nil, fmt.Errorf("invalid timezone offset hours")
	}
	minutes := 0
	if len(parts) > 1 {
		minutes, err = strconv.Atoi(parts[1])
		if err != nil || minutes < 0 || minutes > 59 {
			return nil, fmt.Errorf("invalid timezone offset minutes")
		}
	}
	seconds := sign * (hours*3600 + minutes*60)
	return time.FixedZone(raw, seconds), nil
}

func ParseClock(raw string) (int, int, error) {
	parts := strings.Split(strings.TrimSpace(raw), ":")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("time must be HH:MM")
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, 0, fmt.Errorf("time must be HH:MM")
	}
	return h, m, nil
}

func Validate(s Settings) error {
	if s.DailyReportTime != "" {
		if _, _, err := ParseClock(s.DailyReportTime); err != nil {
			return err
		}
	}
	if strings.TrimSpace(s.DailyReportTimezone) != "" {
		if _, err := ParseTimezone(s.DailyReportTimezone); err != nil {
			return err
		}
	}
	if strings.TrimSpace(s.BackupTime) != "" {
		if _, _, err := ParseClock(s.BackupTime); err != nil {
			return err
		}
	}
	if strings.TrimSpace(s.BackupTimezone) != "" {
		if _, err := ParseTimezone(s.BackupTimezone); err != nil {
			return err
		}
	}
	base := strings.TrimSpace(s.APIBaseURL)
	if base != "" && !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		return fmt.Errorf("tg_api_base_url must start with http:// or https://")
	}
	if s.BackupIntervalHours < 0 || s.BackupIntervalHours > 24*30 {
		return fmt.Errorf("tg_backup_interval_hours must be between 1 and 720")
	}
	return nil
}

func Save(ctx context.Context, store *database.Store, s Settings) error {
	if err := Validate(s); err != nil {
		return err
	}
	interval := s.BackupIntervalHours
	if interval <= 0 {
		interval = 24
	}
	backupTime := strings.TrimSpace(s.BackupTime)
	if backupTime == "" {
		backupTime = DefaultBackupTime
	}
	backupTZ := strings.TrimSpace(s.BackupTimezone)
	if backupTZ == "" {
		backupTZ = DefaultBackupTimezone
	}
	autoEnabled := s.AutoBackupEnabled || s.BackupEnabled
	base := strings.TrimRight(strings.TrimSpace(s.APIBaseURL), "/")
	plain := map[string]string{
		keyEnabled:           strconv.FormatBool(s.Enabled),
		keyChatIDs:           strings.Join(parseChatIDs(strings.Join(s.ChatIDs, ",")), ","),
		keyAPIBaseURL:        base,
		keyDailyEnabled:      strconv.FormatBool(s.DailyReportEnabled),
		keyDailyTime:         strings.TrimSpace(s.DailyReportTime),
		keyDailyTimezone:     strings.TrimSpace(s.DailyReportTimezone),
		keyBackupEnabled:     strconv.FormatBool(autoEnabled),
		keyBackupInterval:    strconv.Itoa(interval),
		keyAutoBackupEnabled: strconv.FormatBool(autoEnabled),
		keyBackupTime:        backupTime,
		keyBackupTimezone:    backupTZ,
		keyAlertsNodes:       strconv.FormatBool(s.AlertsNodeStatus),
		keyAlertsTunnels:     strconv.FormatBool(s.AlertsTunnelStatus),
		keyAlertsSecurity:    strconv.FormatBool(s.AlertsSecurityBan),
		keyAlertsClients:     strconv.FormatBool(s.AlertsClientLimits),
	}
	for k, v := range plain {
		if err := store.SetSetting(ctx, k, v, false); err != nil {
			return err
		}
	}
	if strings.TrimSpace(s.BotToken) != "" {
		if err := store.SetSetting(ctx, keyBotToken, strings.TrimSpace(s.BotToken), true); err != nil {
			return err
		}
	}
	return nil
}
