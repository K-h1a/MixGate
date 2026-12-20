package subserver

import (
	"net/http/httptest"
	"strings"
	"testing"

	"mixgate/internal/models"
)

func TestDetectRequestLangSupportsPanelLocales(t *testing.T) {
	tests := []struct {
		header string
		query  string
		want   string
	}{
		{header: "ru-RU,ru;q=0.9,en;q=0.8", want: "ru"},
		{header: "zh-CN,zh;q=0.9,en;q=0.8", want: "zh"},
		{header: "fa-IR,fa;q=0.9", want: "fa"},
		{header: "en-US,en;q=0.9", want: "en"},
		{header: "ru-RU,fa;q=0.9", want: "ru"},
		{header: "fa-IR;q=0.2,zh-CN;q=0.9", want: "zh"},
		{header: "fa-IR;q=0,zh-CN;q=0.9", want: "zh"},
		{header: "en-US,en;q=0.9", query: "ru", want: "ru"},
	}

	for _, tt := range tests {
		req := httptest.NewRequest("GET", "/sub/token?lang="+tt.query, nil)
		req.Header.Set("Accept-Language", tt.header)
		if got := detectRequestLang(req); got != tt.want {
			t.Errorf("detectRequestLang() = %q, want %q", got, tt.want)
		}
	}
}

func TestBuiltinPreviewUsesRequestedLocaleAndMobileActions(t *testing.T) {
	html, err := RenderPreviewHTML(ThemeLiquidGlass, ViewSettings{}, "https://sub.example.com", "ru")
	if err != nil {
		t.Fatalf("RenderPreviewHTML: %v", err)
	}
	if !strings.Contains(html, `<html lang="ru"`) || !strings.Contains(html, `data-lang="ru"`) {
		t.Fatal("preview should expose the requested locale to the page")
	}
	if !strings.Contains(html, `class="mobile-dock"`) || !strings.Contains(html, `id="mobile-apps"`) {
		t.Fatal("subscription page should render mobile quick actions")
	}
}

func TestCustomTemplateDataSupportsRussianAndChinese(t *testing.T) {
	client := &models.Client{EmailOrName: "demo", Enabled: true}

	for _, tt := range []struct {
		lang string
		dir  string
	}{
		{lang: "ru", dir: "ltr"},
		{lang: "zh", dir: "ltr"},
	} {
		data := BuildCustomTemplateData(client, nil, "https://sub.example.com/sub/demo", ViewSettings{}, tt.lang)
		if data.Lang != tt.lang || data.Dir != tt.dir {
			t.Errorf("BuildCustomTemplateData(%q) language = %q/%q, want %q/%q", tt.lang, data.Lang, data.Dir, tt.lang, tt.dir)
		}
	}
}
