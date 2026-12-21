package subserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"math"
	"strings"
	"time"

	"mixgate/internal/models"
)

const (
	MaxCustomTemplateBytes       = 512 << 10
	MaxCustomTemplateOutputBytes = 1 << 20
)

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len()+len(p) > l.max {
		return 0, errors.New("custom template rendered output exceeds 1 MiB limit")
	}
	return l.buf.Write(p)
}

func sanitizeTemplateURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "tg://") || strings.HasPrefix(lower, "mailto:") {
		return trimmed
	}
	return ""
}

type CustomTemplateConfig struct {
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	URI      string `json:"uri"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
}

type CustomTemplateData struct {
	Username         string
	Status           string
	TrafficUsed      string
	TrafficLimit     string
	TrafficRemaining string
	TrafficPercent   float64
	UploadBytes      int64
	DownloadBytes    int64
	ExpiryDate       string
	DaysLeft         int64
	SubURL           string
	PanelTitle       string
	Lang             string
	Dir              string
	Configs          []CustomTemplateConfig
	ConfigsJSON      string
	SupportURL       string
	Announcement     string
	MaxDevices       int
	ExpiryUnix       int64
}

func BuildCustomTemplateData(client *models.Client, items []models.ExportedConfigItem, subURL string, view ViewSettings, lang string) CustomTemplateData {
	now := time.Now().UTC()
	status := client.Status(now)
	title := strings.TrimSpace(view.BrandTitle)
	if title == "" {
		title = "MixGate"
	}
	if lang != "fa" {
		lang = "en"
	}
	dir := "ltr"
	if lang == "fa" {
		dir = "rtl"
	}

	limitLabel := "Unlimited"
	remainLabel := "Unlimited"
	pct := 0.0
	if client.TrafficLimitBytes > 0 {
		limitLabel = FormatBytes(client.TrafficLimitBytes)
		remainLabel = FormatBytes(client.RemainingBytes())
		pct = float64(client.TrafficUsedBytes) / float64(client.TrafficLimitBytes) * 100
		if pct > 100 {
			pct = 100
		}
		if pct < 0 {
			pct = 0
		}
		pct = math.Round(pct*10) / 10
	}

	expiryDate := "No expiry"
	var expiryUnix int64
	if client.OnHold && client.FirstConnectedAt == nil {
		expiryDate = "Starts on first connect"
	} else if client.ExpiryTime != nil {
		expiryDate = client.ExpiryTime.UTC().Format("2006-01-02 15:04 UTC")
		expiryUnix = client.ExpiryTime.UTC().Unix()
	}

	uploadBytes := client.UploadBytes
	downloadBytes := client.DownloadBytes
	if uploadBytes == 0 && downloadBytes == 0 && client.TrafficUsedBytes > 0 {
		downloadBytes = client.TrafficUsedBytes
	}

	configs := make([]CustomTemplateConfig, 0, len(items))
	if serveable(status) {
		for _, item := range items {
			uri := strings.TrimSpace(item.ShareURI)
			if uri == "" && isWireGuardItem(item) {
				uri = wireGuardConfToURI(item)
			}
			if uri == "" {
				uri = item.Content
			}
			proto := strings.TrimSpace(item.Protocol)
			if proto == "" {
				proto = itemKind(item)
			}
			configs = append(configs, CustomTemplateConfig{
				Name:     item.Label,
				Protocol: proto,
				URI:      uri,
				Host:     item.Address,
				Port:     item.Port,
			})
		}
	}
	cfgJSONBytes, _ := json.Marshal(configs)

	return CustomTemplateData{
		Username:         client.EmailOrName,
		Status:           status,
		TrafficUsed:      FormatBytes(client.TrafficUsedBytes),
		TrafficLimit:     limitLabel,
		TrafficRemaining: remainLabel,
		TrafficPercent:   pct,
		UploadBytes:      uploadBytes,
		DownloadBytes:    downloadBytes,
		ExpiryDate:       expiryDate,
		DaysLeft:         client.RemainingDays(now),
		SubURL:           subURL,
		PanelTitle:       title,
		Lang:             lang,
		Dir:              dir,
		Configs:          configs,
		ConfigsJSON:      string(cfgJSONBytes),
		SupportURL:       sanitizeTemplateURL(view.SupportURL),
		Announcement:     view.Announcement,
		MaxDevices:       client.MaxDevices,
		ExpiryUnix:       expiryUnix,
	}
}

func MockPreviewClientAndItems(subBaseURL string) (*models.Client, []models.ExportedConfigItem, string) {
	exp := time.Now().UTC().Add(21*24*time.Hour + 6*time.Hour)
	client := &models.Client{
		ID:                1,
		EmailOrName:       "alex_pro",
		SubToken:          "preview-demo-token",
		TrafficLimitBytes: 50 * 1024 * 1024 * 1024,
		TrafficUsedBytes:  18*1024*1024*1024 + 430*1024*1024,
		UploadBytes:       3*1024*1024*1024 + 210*1024*1024,
		DownloadBytes:     15*1024*1024*1024 + 220*1024*1024,
		ExpiryTime:        &exp,
		MaxDevices:        3,
		Enabled:           true,
	}
	items := []models.ExportedConfigItem{
		{
			Label:    "Germany · VLESS Reality",
			Protocol: "vless",
			Address:  "de1.example.com",
			Port:     443,
			Filename: "de1-vless.txt",
			ShareURI: "vless://11111111-2222-3333-4444-555555555555@de1.example.com:443?security=reality&encryption=none&flow=xtls-rprx-vision&type=tcp&sni=www.microsoft.com&fp=chrome#Germany-Reality",
			Content:  "vless://11111111-2222-3333-4444-555555555555@de1.example.com:443?security=reality&encryption=none&flow=xtls-rprx-vision&type=tcp&sni=www.microsoft.com&fp=chrome#Germany-Reality",
		},
		{
			Label:    "Netherlands · WireGuard",
			Protocol: "wireguard",
			Address:  "nl1.example.com",
			Port:     51820,
			Filename: "nl1-wg.conf",
			Content:  "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.66.0.2/32\nDNS = 1.1.1.1\nMTU = 1420\n\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nEndpoint = nl1.example.com:51820\nAllowedIPs = 0.0.0.0/0",
		},
		{
			Label:    "Finland · AmneziaWG",
			Protocol: "amneziawg",
			Address:  "fi1.example.com",
			Port:     51821,
			Filename: "fi1-awg.conf",
			Content:  "[Interface]\nPrivateKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=\nAddress = 10.77.0.2/32\nDNS = 1.1.1.1\nMTU = 1380\nJc = 4\nJmin = 40\nJmax = 70\n\n[Peer]\nPublicKey = DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=\nEndpoint = fi1.example.com:51821\nAllowedIPs = 0.0.0.0/0",
		},
	}
	base := strings.TrimRight(strings.TrimSpace(subBaseURL), "/")
	if base == "" {
		base = "https://sub.example.com"
	}
	return client, items, base + "/sub/" + client.SubToken
}

func ValidateCustomTemplate(rawHTML string) (*template.Template, error) {
	trimmed := strings.TrimSpace(rawHTML)
	if trimmed == "" {
		return nil, errors.New("custom template HTML cannot be empty")
	}
	if len(rawHTML) > MaxCustomTemplateBytes {
		return nil, fmt.Errorf("custom template exceeds maximum size of %d KB", MaxCustomTemplateBytes/1024)
	}
	tmpl, err := template.New("custom_sub").Funcs(template.FuncMap{}).Option("missingkey=zero").Parse(rawHTML)
	if err != nil {
		return nil, fmt.Errorf("invalid Go html/template syntax: %w", err)
	}
	client, items, subURL := MockPreviewClientAndItems("https://sub.example.com")
	mockData := BuildCustomTemplateData(client, items, subURL, ViewSettings{
		Theme:        ThemeLinearDark,
		BrandTitle:   "MixGate Preview",
		SupportURL:   "https://t.me/support",
		Announcement: "All servers are operating normally.",
	}, "en")
	lb := &limitedBuffer{max: MaxCustomTemplateOutputBytes}
	if err := tmpl.Execute(lb, mockData); err != nil {
		return nil, fmt.Errorf("template execution check failed: %w", err)
	}
	return tmpl, nil
}

func RenderCustomTemplate(rawHTML string, data CustomTemplateData) (string, error) {
	if len(rawHTML) > MaxCustomTemplateBytes {
		return "", fmt.Errorf("custom template exceeds maximum size of %d KB", MaxCustomTemplateBytes/1024)
	}
	tmpl, err := template.New("custom_sub").Funcs(template.FuncMap{}).Option("missingkey=zero").Parse(rawHTML)
	if err != nil {
		return "", err
	}
	lb := &limitedBuffer{max: MaxCustomTemplateOutputBytes}
	if err := tmpl.Execute(lb, data); err != nil {
		return "", err
	}
	return lb.buf.String(), nil
}

func RenderPreviewHTML(themeOrMode string, view ViewSettings, subBaseURL string, lang string) (string, error) {
	client, items, subURL := MockPreviewClientAndItems(subBaseURL)
	mode := strings.ToLower(strings.TrimSpace(themeOrMode))
	if mode == "custom" {
		raw := view.CustomTemplateHTML
		if strings.TrimSpace(raw) == "" {
			raw = StarterTemplateHTML()
		}
		data := BuildCustomTemplateData(client, items, subURL, view, lang)
		return RenderCustomTemplate(raw, data)
	}
	if mode != "" {
		view.Theme = NormalizeTheme(mode)
	}
	pv := buildPageViewFromData(subURL, client, items, view)
	return renderBuiltinHTML(pv)
}

func StarterTemplateHTML() string {
	return starterTemplateHTML
}

const starterTemplateHTML = `<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.PanelTitle}} - {{.Username}}</title>
<style>
*{box-sizing:border-box}
body{margin:0;padding:24px 16px;font-family:-apple-system,BlinkMacSystemFont,"Vazirmatn","Segoe UI",sans-serif;background:#0b1120;color:#f8fafc;line-height:1.55}
.wrap{max-width:780px;margin:0 auto}
.card{background:rgba(30,41,59,.78);border:1px solid rgba(148,163,184,.2);border-radius:16px;padding:20px;margin-bottom:16px}
.head{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
.title{font-size:1.3rem;font-weight:700}
.badge{padding:4px 12px;border-radius:999px;background:rgba(16,185,129,.18);color:#34d399;font-size:.8rem;font-weight:600;text-transform:uppercase}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-top:16px}
.box{background:rgba(15,23,42,.7);border:1px solid rgba(148,163,184,.16);border-radius:12px;padding:12px}
.box small{display:block;color:#94a3b8;font-size:.75rem}
.box strong{display:block;font-size:1.05rem;margin-top:4px}
.bar{height:8px;border-radius:999px;background:#1e293b;overflow:hidden;margin-top:14px}
.bar span{display:block;height:100%;background:linear-gradient(90deg,#06b6d4,#10b981)}
.mono{font-family:ui-monospace,monospace;font-size:.78rem;background:#0f172a;border:1px solid rgba(148,163,184,.2);border-radius:10px;padding:10px;word-break:break-all;direction:ltr;text-align:left}
.btn{display:inline-block;margin-top:10px;padding:8px 14px;border-radius:10px;border:none;background:#10b981;color:#022c22;font-weight:700;cursor:pointer;text-decoration:none;font-size:.82rem}
.cfg{margin-top:12px;padding-top:12px;border-top:1px solid rgba(148,163,184,.15)}
</style>
</head>
<body>
<div class="wrap">
<div class="card">
<div class="head">
<div>
<div class="title">{{.PanelTitle}} · {{.Username}}</div>
<small style="color:#94a3b8">{{.ExpiryDate}} ({{.DaysLeft}} days left)</small>
</div>
<span class="badge">{{.Status}}</span>
</div>
<div class="bar"><span style="width:{{.TrafficPercent}}%"></span></div>
<div class="grid">
<div class="box"><small>Traffic Used</small><strong>{{.TrafficUsed}}</strong></div>
<div class="box"><small>Traffic Limit</small><strong>{{.TrafficLimit}}</strong></div>
<div class="box"><small>Remaining</small><strong>{{.TrafficRemaining}}</strong></div>
<div class="box"><small>Upload / Download</small><strong>{{.UploadBytes}} / {{.DownloadBytes}}</strong></div>
</div>
</div>
<div class="card">
<h3 style="margin-top:0">Subscription URL</h3>
<div class="mono" id="sub-url">{{.SubURL}}</div>
<button class="btn" type="button" onclick="copyText(document.getElementById('sub-url').textContent,this)">Copy Subscription Link</button>
</div>
<div class="card">
<h3 style="margin-top:0">Configs ({{len .Configs}})</h3>
{{range .Configs}}
<div class="cfg">
<div style="font-weight:600;margin-bottom:6px">{{.Name}} <small style="color:#38bdf8">({{.Protocol}} · {{.Host}}:{{.Port}})</small></div>
<div class="mono">{{.URI}}</div>
</div>
{{end}}
</div>
</div>
<script>
window.MIXGATE_CONFIGS=JSON.parse({{.ConfigsJSON}});
function copyText(text,btn){
if(navigator.clipboard&&window.isSecureContext){navigator.clipboard.writeText(text).then(function(){btn.textContent="Copied!";});return;}
var ta=document.createElement("textarea");ta.value=text;ta.style.position="fixed";ta.style.opacity="0";document.body.appendChild(ta);ta.select();try{document.execCommand("copy");btn.textContent="Copied!";}catch(e){}document.body.removeChild(ta);
}
</script>
</body>
</html>
`
