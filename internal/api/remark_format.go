package api

import (
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"mixgate/internal/models"
)

const (
	DefaultRemarkModel  = "-ie"
	DefaultRemarkPreset = "-ie"
)

type RemarkSettings struct {
	Model  string
	Preset string
}

func NormalizeRemarkModel(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return DefaultRemarkModel
	}
	if len(s) > 16 {
		s = s[:16]
	}
	return s
}

func FormatConfigRemark(settings RemarkSettings, inb *models.Inbound, client *models.Client, host *models.InboundHost) string {
	model := strings.TrimSpace(settings.Model)
	if model == "" {
		model = strings.TrimSpace(settings.Preset)
	}
	if model == "" {
		model = DefaultRemarkModel
	}

	sep := "-"
	tokensStr := model
	if r, size := utf8.DecodeRuneInString(model); size > 0 {
		switch r {
		case 'i', 'e', 'o', 't', 'd', 'I', 'E', 'O', 'T', 'D':
		default:
			sep = string(r)
			tokensStr = model[size:]
		}
	}
	if tokensStr == "" {
		tokensStr = "ie"
	}

	joiner := " " + sep + " "
	if sep == " " {
		joiner = " "
	}

	now := time.Now().UTC()
	parts := make([]string, 0, len(tokensStr))
	for _, ch := range strings.ToLower(tokensStr) {
		var val string
		switch ch {
		case 'i':
			if inb != nil {
				val = strings.TrimSpace(inb.DisplayRemark())
			}
		case 'e':
			if client != nil {
				val = strings.TrimSpace(client.EmailOrName)
			}
		case 'o':
			if host != nil && strings.TrimSpace(host.Remark) != "" {
				val = strings.TrimSpace(interpolateHostRemark(host.Remark, client, inb))
			}
		case 't':
			if client != nil {
				val = formatCompactRemainingTraffic(client)
			}
		case 'd':
			if client != nil {
				val = formatCompactRemainingDays(client, now)
			}
		}
		if val != "" {
			parts = append(parts, val)
		}
	}

	if len(parts) > 0 {
		return strings.Join(parts, joiner)
	}
	if client != nil && strings.TrimSpace(client.EmailOrName) != "" {
		return strings.TrimSpace(client.EmailOrName)
	}
	if inb != nil {
		return strings.TrimSpace(inb.DisplayRemark())
	}
	return "MixGate"
}

func EncodeRemarkFragment(remark string) string {
	return url.PathEscape(strings.TrimSpace(remark))
}

func formatCompactRemainingTraffic(c *models.Client) string {
	rem := c.RemainingBytes()
	if rem < 0 {
		return "∞"
	}
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
		tb = 1024 * gb
	)
	switch {
	case rem >= tb:
		return fmt.Sprintf("%.1fTB", float64(rem)/float64(tb))
	case rem >= gb:
		return fmt.Sprintf("%.1fGB", float64(rem)/float64(gb))
	case rem >= mb:
		return fmt.Sprintf("%.0fMB", float64(rem)/float64(mb))
	case rem >= kb:
		return fmt.Sprintf("%.0fKB", float64(rem)/float64(kb))
	default:
		return fmt.Sprintf("%dB", rem)
	}
}

func formatCompactRemainingDays(c *models.Client, now time.Time) string {
	days := c.RemainingDays(now)
	if days < 0 {
		return "∞"
	}
	return fmt.Sprintf("%dd", days)
}
