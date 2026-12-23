package handler

import (
	"testing"
	"time"

	commonI18n "github.com/webappsgo/cassocial/src/common/i18n"
)

func TestFormatSchedulerTimestampUsesLocaleAndConfiguredZone(t *testing.T) {
	zone, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	base := BaseTemplateData{
		Lang: "de", DateTimeZone: zone.String(),
		AdminDateFormat: "auto", AdminTimeFormat: "auto",
		T: func(key string) string { return commonI18n.Translate("de", key) },
	}
	value := time.Date(2024, time.December, 31, 19, 30, 5, 0, time.UTC)
	if got, want := formatSchedulerTimestamp(value, base), "31.12.2024 20:30:05 CET"; got != want {
		t.Fatalf("scheduler timestamp = %q, want %q", got, want)
	}
}
