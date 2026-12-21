package telegrambot

import (
	"context"
	"fmt"
	"strings"
	"time"

	"mixgate/internal/backup"
	"mixgate/internal/database"
)

const (
	DefaultBackupTime     = "01:00"
	DefaultBackupTimezone = "Asia/Tehran"

	keyAutoBackupEnabled = "tg_auto_backup_enabled"
	keyBackupTime        = "tg_backup_time"
	keyBackupTimezone    = "tg_backup_timezone"
	keyLastBackupDate    = "tg_last_backup_date"
)

var namedTimezoneOffsets = map[string]int{
	"utc":                 0,
	"gmt":                 0,
	"asia/tehran":         3*3600 + 30*60,
	"asia/dubai":          4 * 3600,
	"asia/riyadh":         3 * 3600,
	"asia/istanbul":       3 * 3600,
	"europe/istanbul":     3 * 3600,
	"europe/moscow":       3 * 3600,
	"europe/london":       0,
	"europe/berlin":       1 * 3600,
	"europe/paris":        1 * 3600,
	"europe/amsterdam":    1 * 3600,
	"america/new_york":    -5 * 3600,
	"america/chicago":     -6 * 3600,
	"america/los_angeles": -8 * 3600,
	"america/toronto":     -5 * 3600,
	"asia/singapore":      8 * 3600,
	"asia/tokyo":          9 * 3600,
	"asia/shanghai":       8 * 3600,
	"asia/kolkata":        5*3600 + 30*60,
	"australia/sydney":    10 * 3600,
}

func CommonTimezones() []string {
	return []string{
		"Asia/Tehran",
		"UTC",
		"Asia/Dubai",
		"Europe/Istanbul",
		"Europe/Berlin",
		"Europe/London",
		"Europe/Amsterdam",
		"Europe/Moscow",
		"America/New_York",
		"America/Los_Angeles",
		"Asia/Singapore",
		"Asia/Tokyo",
	}
}

func resolveTimezoneLocation(raw string) (*time.Location, error) {
	v := strings.TrimSpace(raw)
	if v == "" || strings.EqualFold(v, "utc") || strings.EqualFold(v, "z") {
		return time.UTC, nil
	}
	if v[0] == '+' || v[0] == '-' {
		return parseOffsetTimezone(v)
	}
	if loc, err := time.LoadLocation(v); err == nil && loc != nil {
		return loc, nil
	}
	if secs, ok := namedTimezoneOffsets[strings.ToLower(v)]; ok {
		return time.FixedZone(v, secs), nil
	}
	return nil, fmt.Errorf("unknown timezone %q: use an IANA name like Asia/Tehran, UTC, or an offset like +03:30", raw)
}

func ShouldTriggerNightlyBackup(now time.Time, backupTime, tzName, lastBackupDate string) (bool, string, error) {
	clock := strings.TrimSpace(backupTime)
	if clock == "" {
		clock = DefaultBackupTime
	}
	tz := strings.TrimSpace(tzName)
	if tz == "" {
		tz = DefaultBackupTimezone
	}
	loc, err := ParseTimezone(tz)
	if err != nil {
		return false, "", err
	}
	h, m, err := ParseClock(clock)
	if err != nil {
		return false, "", err
	}
	local := now.In(loc)
	today := local.Format("2006-01-02")
	scheduled := time.Date(local.Year(), local.Month(), local.Day(), h, m, 0, 0, loc)
	if !local.Before(scheduled) && strings.TrimSpace(lastBackupDate) != today {
		return true, today, nil
	}
	return false, today, nil
}

func FormatBackupFilename(ts time.Time, tzName string) string {
	loc, err := ParseTimezone(tzName)
	if err != nil || loc == nil {
		loc = time.UTC
	}
	return fmt.Sprintf("mixgate-backup-%s.mgbak", ts.In(loc).Format("2006-01-02"))
}

func FormatBackupCaption(
	ctx context.Context,
	store *database.Store,
	panelVersion string,
	tzName string,
	res *backup.Result,
) string {
	dbEngine := "SQLite"
	if store != nil && store.Engine() == database.EnginePostgres {
		dbEngine = "PostgreSQL"
	}

	var activeNodes, totalNodes int
	var totalClients int64
	if store != nil {
		if nodes, err := store.ListNodes(ctx); err == nil {
			totalNodes = len(nodes)
			for _, n := range nodes {
				if n.Status == "online" {
					activeNodes++
				}
			}
		}
		if users, _, _, _, err := store.GetDashboardTotals(ctx, 0); err == nil {
			totalClients = users
		}
	}

	return fmt.Sprintf(
		"MixGate Backup · %s (%s)\nNodes: %d/%d · Clients: %d",
		strings.TrimSpace(panelVersion),
		dbEngine,
		activeNodes,
		totalNodes,
		totalClients,
	)
}
