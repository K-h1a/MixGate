package subserver

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"mixgate/internal/models"
)

type cardView struct {
	Index       int
	Label       string
	Kind        string
	KindLabel   string
	Filename    string
	Content     string
	ShareURI    string
	IsText      bool
	DownloadURL string
	QR          template.HTML
	HasQR       bool
	OpenURL     template.URL
	OpenLabel   string
	IsRemote    bool
	RemoteName  string
}

type pageView struct {
	Nonce        string
	Theme        string
	ThemeCSS     template.CSS
	BaseCSS      template.CSS
	Script       template.JS
	Brand        string
	ClientName   string
	Status       string
	StatusLabel  string
	Announcement string
	SupportURL   template.URL
	Serveable    bool
	OnHold       bool
	TotalLabel   string
	UsedLabel    string
	RemainLabel  string
	DaysLabel    string
	ExpiryLabel  string
	Devices      int
	UsedPercent  string
	BarHot       bool
	Unlimited    bool
	SubURL       string
	SubQR        template.HTML
	HasSubQR     bool
	Cards        []cardView
	Hub          []hubView
	DeepLinks    []AppLink
}

type hubView struct {
	Key   string
	Label string
	Apps  []AppLink
}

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

var statusLabels = map[string]string{
	models.ClientStatusActive:   "Active",
	models.ClientStatusOnHold:   "On-Hold (Starts on first connect)",
	models.ClientStatusExpired:  "Expired",
	models.ClientStatusDepleted: "Traffic Depleted",
	models.ClientStatusDisabled: "Disabled",
}

func itemKind(item models.ExportedConfigItem) string {
	lowerFile := strings.ToLower(item.Filename)
	switch {
	case item.IsRemote:
		if item.RemoteProtocol != "" {
			return item.RemoteProtocol
		}
		return "remote"
	case strings.HasSuffix(lowerFile, ".conf"):
		return "wireguard"
	case strings.HasSuffix(lowerFile, ".ovpn"):
		return "openvpn"
	case strings.HasSuffix(lowerFile, ".mobileconfig"):
		return "mobileconfig"
	case strings.HasPrefix(item.ShareURI, "tg://"):
		return "mtproto"
	case item.ShareURI != "":
		scheme := strings.ToLower(item.ShareURI[:strings.Index(item.ShareURI+":", ":")])
		if scheme == "ss" {
			return "shadowsocks"
		}
		return scheme
	case strings.Contains(lowerFile, "ikev2"):
		return "ikev2"
	case strings.Contains(lowerFile, "l2tp"):
		return "l2tp"
	default:
		return "config"
	}
}

func kindLabel(kind string) string {
	switch kind {
	case "wireguard":
		return "WireGuard / AmneziaWG"
	case "openvpn":
		return "OpenVPN"
	case "mtproto":
		return "MTProto"
	case "ikev2":
		return "IKEv2"
	case "l2tp":
		return "L2TP/IPsec"
	case "mobileconfig":
		return "Apple Profile"
	default:
		return strings.ToUpper(kind)
	}
}

func newNonce() string {
	buf := make([]byte, 16)
	_, _ = rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

func isSafeSupportURL(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "tg://")
}

func (s *Server) buildPageView(r *http.Request, client *models.Client, view ViewSettings) pageView {
	now := time.Now().UTC()
	status := client.Status(now)
	base := BaseURL(r.Context(), s.store, s.cfg)
	subURL := base + "/sub/" + url.PathEscape(client.SubToken)
	brand := view.BrandTitle
	if brand == "" {
		brand = "MixGate"
	}

	pv := pageView{
		Nonce:        newNonce(),
		Theme:        view.Theme,
		ThemeCSS:     template.CSS(themeCSS(view.Theme)),
		BaseCSS:      template.CSS(baseCSS),
		Script:       template.JS(pageJS),
		Brand:        brand,
		ClientName:   client.EmailOrName,
		Status:       status,
		StatusLabel:  statusLabels[status],
		Announcement: view.Announcement,
		Serveable:    serveable(status),
		OnHold:       status == models.ClientStatusOnHold,
		Devices:      client.MaxDevices,
		SubURL:       subURL,
	}
	if isSafeSupportURL(view.SupportURL) {
		pv.SupportURL = template.URL(view.SupportURL)
	}

	pv.Unlimited = client.TrafficLimitBytes <= 0
	pv.UsedLabel = FormatBytes(client.TrafficUsedBytes)
	if pv.Unlimited {
		pv.TotalLabel = "Unlimited"
		pv.RemainLabel = "Unlimited"
		pv.UsedPercent = "0"
	} else {
		pv.TotalLabel = FormatBytes(client.TrafficLimitBytes)
		pv.RemainLabel = FormatBytes(client.RemainingBytes())
		pct := float64(client.TrafficUsedBytes) / float64(client.TrafficLimitBytes) * 100
		if pct > 100 {
			pct = 100
		}
		pv.UsedPercent = fmt.Sprintf("%.1f", pct)
		pv.BarHot = pct >= 90
	}

	days := client.RemainingDays(now)
	switch {
	case pv.OnHold && client.OnHoldDurationSec > 0:
		pv.DaysLabel = fmt.Sprintf("%d", days)
		pv.ExpiryLabel = "Starts on first connect"
	case days < 0:
		pv.DaysLabel = "Unlimited"
		pv.ExpiryLabel = "No expiry"
	default:
		pv.DaysLabel = fmt.Sprintf("%d", days)
		if client.ExpiryTime != nil {
			pv.ExpiryLabel = client.ExpiryTime.UTC().Format("2006-01-02 15:04 UTC")
		}
	}

	if qr, ok := QRSVG(subURL); ok {
		pv.SubQR = qr
		pv.HasSubQR = true
	}

	name := url.PathEscape(client.EmailOrName)
	pv.DeepLinks = []AppLink{
		{Name: "Hiddify", URL: template.URL("hiddify://import/" + subURL + "#" + name)},
		{Name: "v2rayNG", URL: template.URL("v2rayng://install-config?url=" + url.QueryEscape(subURL) + "#" + name)},
		{Name: "Streisand", URL: template.URL("streisand://import/" + subURL)},
		{Name: "Clash", URL: template.URL("clash://install-config?url=" + url.QueryEscape(subURL))},
	}

	for _, os := range DownloadHub() {
		pv.Hub = append(pv.Hub, hubView{Key: os.Key, Label: os.Label, Apps: os.Apps})
	}

	if pv.Serveable {
		items := s.exportItems(r, client)
		wgIndex := 0
		for i, item := range items {
			kind := itemKind(item)
			card := cardView{
				Index:      i,
				Label:      item.Label,
				Kind:       kind,
				KindLabel:  kindLabel(kind),
				Filename:   item.Filename,
				Content:    item.Content,
				ShareURI:   item.ShareURI,
				IsRemote:   item.IsRemote,
				RemoteName: item.RemotePanelName,
			}
			switch {
			case isWireGuardItem(item):
				card.DownloadURL = fmt.Sprintf("%s/wg/%d.conf", subURL, wgIndex)
				wgIndex++
				if qr, ok := QRSVG(item.Content); ok {
					card.QR, card.HasQR = qr, true
				}
			case isOpenVPNItem(item):
				card.DownloadURL = subURL + "/ovpn"
			case item.ShareURI != "":
				card.Content = item.ShareURI
				if qr, ok := QRSVG(item.ShareURI); ok {
					card.QR, card.HasQR = qr, true
				}
				if kind == "mtproto" {
					card.OpenURL = template.URL(item.ShareURI)
					card.OpenLabel = "Open in Telegram"
				}
			default:
				card.IsText = true
				if strings.HasSuffix(strings.ToLower(item.Filename), ".mobileconfig") {
					card.IsText = false
					card.DownloadURL = fmt.Sprintf("%s/file/%d", subURL, i)
				}
			}
			pv.Cards = append(pv.Cards, card)
		}
	}
	return pv
}

func (s *Server) renderPage(w http.ResponseWriter, r *http.Request, client *models.Client, view ViewSettings) {
	pv := s.buildPageView(r, client, view)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", fmt.Sprintf(
		"default-src 'none'; style-src 'nonce-%s'; script-src 'nonce-%s'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
		pv.Nonce, pv.Nonce))
	w.WriteHeader(http.StatusOK)
	_ = pageTemplate.Execute(w, pv)
}

var pageTemplate = template.Must(template.New("page").Parse(pageHTML))

const pageHTML = `<!doctype html>
<html lang="en" dir="ltr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>{{.Brand}} · {{.ClientName}}</title>
<style nonce="{{.Nonce}}">{{.BaseCSS}}{{.ThemeCSS}}</style>
</head>
<body data-theme="{{.Theme}}">
<div class="wrap">
<div class="top">
<div class="brand"><span class="logo"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2l8 4v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V6z"/><path d="M9 12l2 2 4-4"/></svg></span><span>{{.Brand}}</span></div>
<div class="actions">
{{if .SupportURL}}<a class="btn" href="{{.SupportURL}}" rel="noopener noreferrer" target="_blank"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg><span data-i18n="support">Support</span></a>{{end}}
<button class="btn" id="lang-toggle" type="button"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg><span data-i18n="lang">فارسی</span></button>
</div>
</div>
{{if .Announcement}}<div class="notice">{{.Announcement}}</div>{{end}}
<div class="card">
<div class="hero">
<div class="name">{{.ClientName}}</div>
<span class="badge {{.Status}}"><i></i><span data-i18n="status.{{.Status}}">{{.StatusLabel}}</span></span>
</div>
{{if .OnHold}}<p data-i18n="onhold.note" class="kpi l">Subscription time starts on your first connection.</p>{{end}}
{{if not .Serveable}}<p data-i18n="inactive">This subscription is not active, so configs are hidden.</p>{{end}}
<div class="meter"><svg viewBox="0 0 100 2" preserveAspectRatio="none"><rect class="track" width="100" height="2"/><rect class="bar{{if .BarHot}} hot{{end}}" width="{{.UsedPercent}}" height="2"/></svg></div>
</div>
<div class="card">
<div class="kpis">
<div class="kpi"><div class="l" data-i18n="kpi.total">Total Traffic</div><div class="v">{{if .Unlimited}}<span data-i18n="unlimited">Unlimited</span>{{else}}{{.TotalLabel}}{{end}}</div></div>
<div class="kpi"><div class="l" data-i18n="kpi.used">Used Traffic</div><div class="v">{{.UsedLabel}}</div></div>
<div class="kpi"><div class="l" data-i18n="kpi.remaining">Remaining Traffic</div><div class="v">{{if .Unlimited}}<span data-i18n="unlimited">Unlimited</span>{{else}}{{.RemainLabel}}{{end}}</div></div>
<div class="kpi"><div class="l" data-i18n="kpi.days">Remaining Days</div><div class="v">{{.DaysLabel}}</div>{{if .ExpiryLabel}}<div class="l">{{.ExpiryLabel}}</div>{{end}}</div>
<div class="kpi"><div class="l" data-i18n="kpi.devices">Device Limit</div><div class="v">{{.Devices}}</div></div>
</div>
</div>
<div class="card">
<h2 data-i18n="sub.title">Subscription Link</h2>
<div class="row">
{{if .HasSubQR}}<div class="qr">{{.SubQR}}</div>{{end}}
<div class="linkbox">
<p class="kpi l" data-i18n="sub.hint">Import this link into your VPN app or scan the QR code.</p>
<div class="mono" id="sub-url">{{.SubURL}}</div>
<div class="imports">
<button class="btn primary" type="button" data-copy="sub-url"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg><span data-i18n="copy">Copy</span></button>
</div>
<div class="imports">
{{range .DeepLinks}}<a class="btn small" href="{{.URL}}">{{.Name}}</a>{{end}}
</div>
</div>
</div>
</div>
{{if .Serveable}}{{if .Cards}}
<div class="card">
<h2 data-i18n="configs.title">All Configs</h2>
{{range .Cards}}
<div class="cfg">
<div class="hd"><div class="title">{{.Label}}<span class="tag">{{.KindLabel}}</span>{{if .IsRemote}}<span class="tag">{{.RemoteName}}</span>{{end}}</div>
<div class="imports">
{{if .DownloadURL}}<a class="btn small" href="{{.DownloadURL}}"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3"/></svg><span data-i18n="download">Download</span></a>{{end}}
{{if .OpenURL}}<a class="btn small primary" href="{{.OpenURL}}"><span data-i18n="open">Open in Telegram</span></a>{{end}}
{{if .Content}}<button class="btn small" type="button" data-copy="cfg-{{.Index}}"><span data-i18n="copy">Copy</span></button>{{end}}
{{if .HasQR}}<button class="btn small" type="button" data-qr-toggle="qr-{{.Index}}"><span data-i18n="qr">QR</span></button>{{end}}
</div></div>
<div class="mono" id="cfg-{{.Index}}">{{.Content}}</div>
{{if .HasQR}}<div class="qr hidden" id="qr-{{.Index}}">{{.QR}}</div>{{end}}
</div>
{{end}}
</div>
{{end}}{{end}}
<div class="card">
<h2 data-i18n="apps.title">Download Apps</h2>
<div class="tabs" role="tablist">
{{range .Hub}}<button class="tab" type="button" role="tab" aria-selected="false" data-os-tab="{{.Key}}">{{.Label}}</button>{{end}}
</div>
{{range .Hub}}
<div class="apps hidden" data-os-panel="{{.Key}}">
{{range .Apps}}<a class="app" href="{{.URL}}" rel="noopener noreferrer" target="_blank"><span>{{.Name}}</span><small>{{.Note}}</small></a>{{end}}
</div>
{{end}}
</div>
<div class="foot">{{.Brand}} · <a href="https://github.com/Mrzinex/MixGate" target="_blank" rel="noopener noreferrer" style="color:inherit;text-decoration:underline;opacity:0.85">Powered by MixGate</a></div>
</div>
<div class="toast" id="mg-toast" role="status" aria-live="polite"></div>
<script nonce="{{.Nonce}}">{{.Script}}</script>
</body>
</html>
`
