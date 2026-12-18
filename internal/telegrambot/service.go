package telegrambot

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"strconv"
	"sync"
	"time"

	"mixgate/internal/backup"
	"mixgate/internal/database"
	"mixgate/internal/events"
	"mixgate/internal/models"
)

type Service struct {
	store    *database.Store
	hc       *http.Client
	version  string
	cooldown time.Duration
	now      func() time.Time

	mu        sync.Mutex
	lastAlert map[string]time.Time

	stopOnce sync.Once
	stopCh   chan struct{}
	doneCh   chan struct{}
}

func New(store *database.Store, version string) *Service {
	return &Service{
		store:     store,
		hc:        newHTTPClient(),
		version:   version,
		cooldown:  10 * time.Minute,
		now:       time.Now,
		lastAlert: make(map[string]time.Time),
		stopCh:    make(chan struct{}),
		doneCh:    make(chan struct{}),
	}
}

func (s *Service) SetCooldown(d time.Duration) {
	s.mu.Lock()
	s.cooldown = d
	s.mu.Unlock()
}

func (s *Service) SetClock(fn func() time.Time) {
	s.mu.Lock()
	s.now = fn
	s.mu.Unlock()
}

func (s *Service) Attach(bus *events.Bus) {
	bus.Subscribe(func(e events.Event) {
		go s.HandleEvent(e)
	})
}

func (s *Service) alertEnabled(cfg Settings, eventType string) bool {
	switch eventType {
	case events.NodeOffline, events.NodeOnline:
		return cfg.AlertsNodeStatus
	case events.TunnelDown, events.TunnelUp:
		return cfg.AlertsTunnelStatus
	case events.SecurityBan:
		return cfg.AlertsSecurityBan
	case events.ClientExpired, events.ClientQuotaReached:
		return cfg.AlertsClientLimits
	default:
		return false
	}
}

func alertIcon(eventType string) string {
	switch eventType {
	case events.NodeOffline, events.TunnelDown:
		return "🚨"
	case events.NodeOnline, events.TunnelUp:
		return "✅"
	case events.SecurityBan:
		return "🛡"
	default:
		return "⚠️"
	}
}

func (s *Service) HandleEvent(e events.Event) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cfg := Load(ctx, s.store)
	if !cfg.Enabled || !s.alertEnabled(cfg, e.Type) {
		return
	}
	key := e.Key
	if key == "" {
		key = e.Title
	}
	dedupKey := e.Type + "|" + key

	s.mu.Lock()
	now := s.now()
	if last, ok := s.lastAlert[dedupKey]; ok && now.Sub(last) < s.cooldown {
		s.mu.Unlock()
		return
	}
	s.lastAlert[dedupKey] = now
	for k, t := range s.lastAlert {
		if now.Sub(t) > 24*time.Hour {
			delete(s.lastAlert, k)
		}
	}
	s.mu.Unlock()

	text := fmt.Sprintf("%s <b>%s</b>\n%s\n<i>%s</i>", alertIcon(e.Type), html.EscapeString(e.Title), html.EscapeString(e.Message), html.EscapeString(e.At.UTC().Format("2006-01-02 15:04:05 UTC")))
	err := sendMessage(ctx, s.hc, cfg, text)
	s.logResult(ctx, e.Type, e.Title, err)
}

func (s *Service) logResult(ctx context.Context, eventType, summary string, err error) {
	status := models.NotifyStatusSent
	errMsg := ""
	if err != nil {
		status = models.NotifyStatusFailed
		errMsg = err.Error()
	}
	_ = s.store.InsertNotificationLog(ctx, models.NotifyChannelTelegram, eventType, status, summary, errMsg)
}

func (s *Service) SendReport(ctx context.Context, persistSnapshot bool) error {
	cfg := Load(ctx, s.store)
	text, total, err := BuildReport(ctx, s.store, s.now())
	if err != nil {
		s.logResult(ctx, "report", "daily report", err)
		return err
	}
	err = sendMessage(ctx, s.hc, cfg, text)
	s.logResult(ctx, "report", "daily status report", err)
	if err == nil && persistSnapshot {
		_ = s.store.SetSetting(ctx, keyTrafficSnapshot, strconv.FormatInt(total, 10), false)
	}
	return err
}

func (s *Service) SendBackup(ctx context.Context) error {
	cfg := Load(ctx, s.store)
	passphrase := s.store.GetSettingOrDefault(ctx, KeyBackupPassphrase, "")
	res, err := backup.Create(ctx, s.store, passphrase)
	if err != nil {
		s.logResult(ctx, "backup", "encrypted backup", err)
		return err
	}
	caption := fmt.Sprintf("🗄 <b>MixGate encrypted backup</b>\n🕒 %s\n🏷 Version: <code>%s</code>\n🔑 SHA-256: <code>%s</code>",
		html.EscapeString(res.Created.UTC().Format("2006-01-02 15:04:05 UTC")), html.EscapeString(s.version), res.SHA256)
	err = sendDocument(ctx, s.hc, cfg, res.Filename, res.Data, caption)
	s.logResult(ctx, "backup", res.Filename+" sha256:"+res.SHA256[:16], err)
	if err == nil {
		_ = s.store.SetSetting(ctx, keyLastBackupAt, s.now().UTC().Format(time.RFC3339), false)
	}
	return err
}

func (s *Service) Tick(ctx context.Context) {
	cfg := Load(ctx, s.store)
	if !cfg.Enabled || !cfg.HasBotToken || len(cfg.ChatIDs) == 0 {
		return
	}
	now := s.now()

	if cfg.DailyReportEnabled {
		loc, err := ParseTimezone(cfg.DailyReportTimezone)
		h, m, cerr := ParseClock(cfg.DailyReportTime)
		if err == nil && cerr == nil {
			local := now.In(loc)
			today := local.Format("2006-01-02")
			scheduled := time.Date(local.Year(), local.Month(), local.Day(), h, m, 0, 0, loc)
			last := s.store.GetSettingOrDefault(ctx, keyLastReportDate, "")
			if !local.Before(scheduled) && last != today {
				_ = s.store.SetSetting(ctx, keyLastReportDate, today, false)
				_ = s.SendReport(ctx, true)
			}
		}
	}

	if cfg.BackupEnabled {
		interval := time.Duration(cfg.BackupIntervalHours) * time.Hour
		var lastAt time.Time
		if raw := s.store.GetSettingOrDefault(ctx, keyLastBackupAt, ""); raw != "" {
			lastAt, _ = time.Parse(time.RFC3339, raw)
		}
		if lastAt.IsZero() || now.Sub(lastAt) >= interval {
			_ = s.SendBackup(ctx)
			if lastAt.IsZero() || now.Sub(lastAt) >= interval {
				_ = s.store.SetSetting(ctx, keyLastBackupAt, now.UTC().Format(time.RFC3339), false)
			}
		}
	}
}

func (s *Service) Start() {
	go func() {
		defer close(s.doneCh)
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-s.stopCh:
				return
			case <-ticker.C:
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
				s.Tick(ctx)
				cancel()
			}
		}
	}()
}

func (s *Service) Stop() {
	s.stopOnce.Do(func() { close(s.stopCh) })
}
