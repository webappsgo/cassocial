package handler

import (
	"testing"

	"github.com/webappsgo/cassocial/src/config"
)

func TestBrandingTextResolution(t *testing.T) {
	router := &Router{cfg: &config.Config{Server: config.ServerConfig{I18N: config.I18NConfig{DefaultLanguage: "fr"}}}}
	localized := config.LocalizedText{Values: map[string]string{"de": "Deutsch", "en": "English", "fr": "Français"}, Order: []string{"de", "en", "fr"}}
	cases := []struct {
		name     string
		language string
		value    config.LocalizedText
		want     string
	}{
		{name: "scalar", language: "de", value: config.LocalizedText{Scalar: "Shared"}, want: "Shared"},
		{name: "request language", language: "de", value: localized, want: "Deutsch"},
		{name: "configured default", language: "ja", value: localized, want: "Français"},
		{name: "English fallback", language: "ja", value: config.LocalizedText{Values: map[string]string{"en": "English", "de": "Deutsch"}, Order: []string{"de", "en"}}, want: "English"},
		{name: "first entry fallback", language: "ja", value: config.LocalizedText{Values: map[string]string{"de": "Deutsch", "it": "Italiano"}, Order: []string{"it", "de"}}, want: "Italiano"},
		{name: "present empty request-language value", language: "de", value: config.LocalizedText{Values: map[string]string{"de": "", "fr": "Français"}, Order: []string{"de", "fr"}}, want: ""},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if got := router.brandingText(test.value, test.language); got != test.want {
				t.Fatalf("brandingText() = %q, want %q", got, test.want)
			}
		})
	}
}
