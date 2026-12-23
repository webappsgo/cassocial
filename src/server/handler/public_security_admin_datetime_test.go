package handler

import (
	"testing"
	"time"
)

func TestAdminSecurityReportTimestampUsesLocaleAndZone(t *testing.T) {
	zone, err := time.LoadLocation("UTC")
	if err != nil {
		t.Fatal(err)
	}
	translations := map[string]string{
		"format.date":     "02.01.2006",
		"format.time":     "15:04",
		"format.datetime": "02.01.2006 15:04:05 MST",
		"format.am":       "AM",
		"format.pm":       "PM",
		"format.digits":   "0123456789",
	}
	base := BaseTemplateData{
		Lang:            "de",
		DateTimeZone:    "UTC",
		AdminDateFormat: "auto",
		AdminTimeFormat: "auto",
		T:               func(key string) string { return translations[key] },
	}
	got := formatAdminSecurityReportReceivedAt(base, time.Date(2024, time.December, 31, 14, 30, 5, 0, zone).Unix())
	if got != "31.12.2024 14:30:05 UTC" {
		t.Fatalf("received timestamp = %q, want German layout in UTC", got)
	}
}
