package handler

import (
	"testing"
	"time"
)

func TestLocalizedDateTimeFormatsUseLocaleZoneAndExplicitChoices(t *testing.T) {
	translations := map[string]string{
		"format.date":     "02.01.2006",
		"format.time":     "15:04",
		"format.datetime": "02.01.2006 15:04:05 MST",
		"format.am":       "AM",
		"format.pm":       "PM",
		"format.digits":   "0123456789",
	}
	translate := func(key string) string { return translations[key] }
	zone, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	value := time.Date(2024, time.December, 31, 14, 30, 5, 0, time.UTC)
	if got := formatLocalizedDate(value, "auto", "de", zone, translate); got != "31.12.2024" {
		t.Errorf("automatic date = %q, want 31.12.2024", got)
	}
	if got := formatLocalizedTime(value, "auto", "de", zone, translate); got != "15:30" {
		t.Errorf("automatic time = %q, want 15:30", got)
	}
	if got := formatLocalizedDateTime(value, "auto", "auto", "de", zone, translate); got != "31.12.2024 15:30:05 CET" {
		t.Errorf("automatic date/time = %q, want localized German date/time in CET", got)
	}
	if got := formatTemplateTime("2024-12-31T14:30:05Z", "auto", "auto", "de", zone, translate); got != "31.12.2024 15:30:05 CET" {
		t.Errorf("RFC 3339 template timestamp = %q, want localized German date/time in CET", got)
	}
	if got := formatTemplateTime("invalid", "auto", "auto", "de", zone, translate); got != "" {
		t.Errorf("invalid template timestamp = %q, want empty", got)
	}
	if got := formatLocalizedDate(value, "MM/DD/YYYY", "en", zone, translate); got != "12/31/2024" {
		t.Errorf("explicit date = %q, want 12/31/2024", got)
	}
	if got := formatLocalizedTime(value, "12h", "en", zone, translate); got != "3:30 PM" {
		t.Errorf("explicit time = %q, want 3:30 PM", got)
	}
	if got := formatLocalizedDateTime(value, "MM/DD/YYYY", "12h", "en", zone, translate); got != "12/31/2024 3:30:05 PM CET" {
		t.Errorf("explicit date/time = %q, want explicit choices in the request zone", got)
	}
}

func TestLocalizedDateTimeFormatsSubstituteArabicDigitsAndDayPeriod(t *testing.T) {
	translations := map[string]string{
		"format.date":     "02/01/2006",
		"format.time":     "3:04 PM",
		"format.datetime": "02/01/2006 3:04:05 PM MST",
		"format.am":       "ص",
		"format.pm":       "م",
		"format.digits":   "٠١٢٣٤٥٦٧٨٩",
	}
	translate := func(key string) string { return translations[key] }
	value := time.Date(2024, time.December, 31, 15, 30, 5, 0, time.UTC)
	got := formatLocalizedDateTime(value, "auto", "auto", "ar", time.UTC, translate)
	if got != "٣١/١٢/٢٠٢٤ ٣:٣٠:٠٥ م UTC" {
		t.Errorf("Arabic date/time = %q, want Arabic digits and PM marker", got)
	}
}

func TestTemplateZoneFallsBackToConfiguredServerTimezone(t *testing.T) {
	t.Setenv("TZ", "Europe/Berlin")
	if got := templateZone(BaseTemplateData{}).String(); got != "Europe/Berlin" {
		t.Fatalf("template zone = %q, want configured server timezone", got)
	}
	t.Setenv("TZ", "Invalid/ServerZone")
	if got := templateZone(BaseTemplateData{}).String(); got != "America/New_York" {
		t.Fatalf("template zone for invalid TZ = %q, want default server timezone", got)
	}
}
