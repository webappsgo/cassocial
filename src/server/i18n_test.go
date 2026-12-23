package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	commonI18n "github.com/webappsgo/cassocial/src/common/i18n"
)

func TestDecodeLocaleFlattensPluralMessagesForRuntimeLookups(t *testing.T) {
	got, err := decodeLocale([]byte(`{"meta":{"language":"en"},"plurals":{"duration":{"days":{"one":"day","other":"days"}}}}`))
	if err != nil {
		t.Fatalf("decodeLocale() error = %v", err)
	}
	if got["plurals.duration.days.one"] != "day" || got["plurals.duration.days.other"] != "days" {
		t.Fatalf("decoded plural messages = %#v", got)
	}
}

func TestNewI18N_NoDir(t *testing.T) {
	i := NewI18N("", "en")
	if i == nil {
		t.Fatal("NewI18N returned nil")
	}
	// Embedded locale files are always loaded, so i18n is always enabled.
	if !i.enabled {
		t.Error("i18n should be enabled (embedded locales are always loaded)")
	}
}

func TestNewI18NIgnoresExternalLocaleFiles(t *testing.T) {
	configDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(configDir, "i18n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "i18n", "en.json"), []byte(`{"health.title":"External override"}`), 0600); err != nil {
		t.Fatal(err)
	}
	i := NewI18N(configDir, "en")
	if got := i.Translate("health.title", "en"); got != "Health Status" {
		t.Errorf("Translate(health.title) = %q, want embedded value", got)
	}
}

func TestTranslate_DisabledKey(t *testing.T) {
	// Embedded locales are always loaded; look for a key that does not exist in any locale.
	i := NewI18N(t.TempDir(), "en")
	result := i.Translate("nonexistent.key.xyz", "en")
	if result != "nonexistent.key.xyz" {
		t.Errorf("Translate (missing key) = %q, want key itself", result)
	}
}

func TestTranslate_Found(t *testing.T) {
	i := NewI18N("", "en")

	if got := i.Translate("health.title", "en"); got != "Health Status" {
		t.Errorf("Translate(health.title, en) = %q, want Health Status", got)
	}
}

func TestTranslate_FallbackToDefault(t *testing.T) {
	i := NewI18N("", "en")

	if got := i.Translate("missing.key", "fr"); got != "missing.key" {
		t.Errorf("Translate fallback = %q, want missing.key", got)
	}
}

func TestTranslate_KeyNotFound(t *testing.T) {
	i := NewI18N("", "en")

	if got := i.Translate("missing_key", "en"); got != "missing_key" {
		t.Errorf("Translate missing key = %q, want key itself", got)
	}
}

func TestTranslate_NoDefaultLang(t *testing.T) {
	i := NewI18N("", "unsupported")

	if got := i.Translate("health.title", "xx"); got != "Health Status" {
		t.Errorf("Translate no-default = %q, want English fallback", got)
	}
}

func TestDetectLanguage_QueryParam(t *testing.T) {
	i := NewI18N("", "en")

	req := httptest.NewRequest("GET", "/?lang=es", nil)
	if got := i.DetectLanguage(req); got != "es" {
		t.Errorf("DetectLanguage (query) = %q, want es", got)
	}
}

func TestDetectLanguage_QueryParamUnknown(t *testing.T) {
	i := NewI18N("", "en")

	req := httptest.NewRequest("GET", "/?lang=unknown", nil)
	if got := i.DetectLanguage(req); got != "en" {
		t.Errorf("DetectLanguage (unknown query) = %q, want en (default)", got)
	}
}

func TestDetectLanguage_Cookie(t *testing.T) {
	i := NewI18N("", "en")

	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(&http.Cookie{Name: "lang", Value: "fr"})
	if got := i.DetectLanguage(req); got != "fr" {
		t.Errorf("DetectLanguage (cookie) = %q, want fr", got)
	}
}

func TestDetectLanguage_AcceptLanguageHeader(t *testing.T) {
	i := NewI18N("", "en")

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Accept-Language", "de-DE,de;q=0.9,en;q=0.8")
	if got := i.DetectLanguage(req); got != "de" {
		t.Errorf("DetectLanguage (accept-language) = %q, want de", got)
	}
}

func TestDetectLanguage_Default(t *testing.T) {
	i := NewI18N("", "en")

	req := httptest.NewRequest("GET", "/", nil)
	if got := i.DetectLanguage(req); got != "en" {
		t.Errorf("DetectLanguage (default) = %q, want en", got)
	}
}

func TestGetAvailableLanguages(t *testing.T) {
	i := NewI18N("", "en")

	langs := i.GetAvailableLanguages()
	want := commonI18n.LanguageCodes()
	if len(langs) != len(want) {
		t.Fatalf("GetAvailableLanguages = %v, want %v", langs, want)
	}
	for index := range want {
		if langs[index] != want[index] {
			t.Errorf("GetAvailableLanguages = %v, want %v", langs, want)
			break
		}
	}
}

func TestIsRTL(t *testing.T) {
	i := NewI18N(t.TempDir(), "en")

	rtl := []string{"ar"}
	for _, lang := range rtl {
		if !i.IsRTL(lang) {
			t.Errorf("IsRTL(%q) = false, want true", lang)
		}
	}

	ltr := []string{"en", "es", "fr", "de", "it", "zh", "ja", "he", "fa", "ur"}
	for _, lang := range ltr {
		if i.IsRTL(lang) {
			t.Errorf("IsRTL(%q) = true, want false", lang)
		}
	}
}

func TestGetDirection(t *testing.T) {
	i := NewI18N(t.TempDir(), "en")

	if got := i.GetDirection("ar"); got != "rtl" {
		t.Errorf("GetDirection(ar) = %q, want rtl", got)
	}
	if got := i.GetDirection("en"); got != "ltr" {
		t.Errorf("GetDirection(en) = %q, want ltr", got)
	}
}

func TestDetectLanguage_CookieUnknownLang(t *testing.T) {
	i := NewI18N("", "en")

	req := httptest.NewRequest("GET", "/", nil)
	// Unknown language falls back to English.
	req.AddCookie(&http.Cookie{Name: "lang", Value: "zz"})
	if got := i.DetectLanguage(req); got != "en" {
		t.Errorf("DetectLanguage (unknown cookie) = %q, want en (default)", got)
	}
}
