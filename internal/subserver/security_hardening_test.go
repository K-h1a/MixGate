package subserver

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"mixgate/internal/models"
)

func TestMissLimiterBoundedMemoryAndExpirySweep(t *testing.T) {
	const capLimit = 50
	now := time.Unix(1735689600, 0).UTC()
	limiter := newMissLimiterWithCap(5, time.Minute, capLimit)
	limiter.setClock(func() time.Time { return now })

	for i := 0; i < capLimit*2+25; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i)
		limiter.record(ip)
		now = now.Add(10 * time.Millisecond)
		if got := limiter.len(); got > capLimit {
			t.Fatalf("missLimiter records exceeded maxRecords=%d: got %d", capLimit, got)
		}
	}

	now = now.Add(2 * time.Minute)
	if limiter.blocked("198.51.100.1") {
		t.Fatal("expected expired IP not to be blocked")
	}
	if got := limiter.len(); got != 0 {
		t.Fatalf("expected global expiry sweep to purge all expired entries, got %d", got)
	}
}

func TestCustomTemplateSandboxXSSAndOutputCap(t *testing.T) {
	client := &models.Client{
		ID:          1,
		EmailOrName: `<script>alert("xss")</script>`,
		SubToken:    "tok-xss-test",
		Enabled:     true,
	}
	view := ViewSettings{
		BrandTitle:   `<img src=x onerror=alert(1)>`,
		SupportURL:   `javascript:alert(1)`,
		Announcement: `<b>bold</b><script>evil()</script>`,
	}
	data := BuildCustomTemplateData(client, nil, "https://sub.example.com/sub/tok", view, "en")
	if data.SupportURL != "" {
		t.Fatalf("expected javascript: SupportURL to be stripped, got %q", data.SupportURL)
	}

	tmplHTML := `<!doctype html><html><body><h1>{{.PanelTitle}}</h1><p>{{.Username}}</p><p>{{.Announcement}}</p></body></html>`
	out, err := RenderCustomTemplate(tmplHTML, data)
	if err != nil {
		t.Fatalf("RenderCustomTemplate failed: %v", err)
	}
	if strings.Contains(out, "<script>") || strings.Contains(out, "<img src=x") {
		t.Fatalf("expected HTML escaping of XSS payloads, got: %s", out)
	}

	bigBlock := strings.Repeat("A", 128*1024)
	var b strings.Builder
	b.WriteString("{{range .Configs}}")
	b.WriteString(bigBlock)
	b.WriteString("{{end}}")
	many := make([]CustomTemplateConfig, 12)
	data.Configs = many
	if _, err := RenderCustomTemplate(b.String(), data); err == nil {
		t.Fatal("expected template output exceeding 1 MiB cap to fail")
	}
}

func TestSanitizeAttachmentFilenameBlocksTraversal(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"../../etc/passwd", "passwd"},
		{`..\..\windows\system32\config.conf`, "config.conf"},
		{"evil\r\nX-Injected: yes.conf", "evilX-Injected: yes.conf"},
		{`quote"name.ovpn`, "quotename.ovpn"},
		{"..", "download.txt"},
		{"", "download.txt"},
	}
	for _, tc := range cases {
		if got := sanitizeAttachmentFilename(tc.in); got != tc.want {
			t.Fatalf("sanitizeAttachmentFilename(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
