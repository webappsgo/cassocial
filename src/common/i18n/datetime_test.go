package i18n

import (
	"testing"
	"time"
)

func TestFormatTimeInZoneUsesLocaleLayoutDigitsAndExplicitZone(t *testing.T) {
	value := time.Date(2024, time.December, 31, 15, 30, 5, 0, time.UTC)
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := FormatTimeInZone(value, "de", berlin), "31.12.2024 16:30:05 CET"; got != want {
		t.Fatalf("German timestamp = %q, want %q", got, want)
	}
	if got, want := FormatTimeInZone(value, "ar", time.UTC), "٣١/١٢/٢٠٢٤ ٣:٣٠:٠٥ م UTC"; got != want {
		t.Fatalf("Arabic timestamp = %q, want %q", got, want)
	}
	if got, want := FormatTimeInZone(value, "en", nil), "December 31, 2024 at 15:30:05 UTC"; got != want {
		t.Fatalf("nil-zone timestamp = %q, want explicit UTC %q", got, want)
	}
}
