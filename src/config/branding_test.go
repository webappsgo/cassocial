package config

import (
	"testing"

	"gopkg.in/yaml.v3"
)

func TestBrandingLocalizedYAMLAndUnknownLanguages(t *testing.T) {
	var branding BrandingConfig
	if err := yaml.Unmarshal([]byte("tagline:\n  en: English\n  fr: Français\n  xx: ignored\ndescription: Shared description\n"), &branding); err != nil {
		t.Fatal(err)
	}
	if err := branding.Validate(I18NConfig{DefaultLanguage: "en", AvailableLanguages: []string{"en", "fr"}}); err != nil {
		t.Fatal(err)
	}
	tagline := branding.Tagline
	if len(tagline.Values) != 2 || tagline.Values["fr"] != "Français" || tagline.Order[0] != "en" {
		t.Fatalf("tagline = %#v, want supported language map", branding.Tagline)
	}
	if description := branding.Description.Scalar; description != "Shared description" {
		t.Fatalf("description = %#v, want scalar text", branding.Description)
	}
	if got := tagline.Order; len(got) != 2 || got[1] != "fr" {
		t.Fatalf("tagline order = %v, want [en fr]", got)
	}
	encoded, err := yaml.Marshal(branding)
	if err != nil {
		t.Fatal(err)
	}
	var roundTrip BrandingConfig
	if err := yaml.Unmarshal(encoded, &roundTrip); err != nil {
		t.Fatal(err)
	}
	if len(roundTrip.Tagline.Order) != 2 || roundTrip.Tagline.Order[0] != "en" || roundTrip.Tagline.Order[1] != "fr" {
		t.Fatalf("round-trip tagline order = %v, want [en fr]", roundTrip.Tagline.Order)
	}
}

func TestMarshalBrandingCommentedPreservesLocalizedMap(t *testing.T) {
	cfg := &Config{}
	cfg.Server.Branding.Tagline = LocalizedText{
		Values: map[string]string{"fr": "Français", "en": "English"},
		Order:  []string{"fr", "en"},
	}
	data, err := cfg.MarshalBrandingCommented()
	if err != nil {
		t.Fatal(err)
	}
	var decoded Config
	if err := yaml.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if got := decoded.Server.Branding.Tagline.Order; len(got) != 2 || got[0] != "fr" || got[1] != "en" {
		t.Fatalf("commented YAML tagline order = %v, want [fr en]", got)
	}
}
