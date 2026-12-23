package format

import (
	"strings"
	"testing"
	"time"
)

func TestDurationUsesAtMostTwoLocalizedUnits(t *testing.T) {
	translations := map[string]string{
		"plurals.duration.days.one":      "day",
		"plurals.duration.days.other":    "days",
		"plurals.duration.hours.one":     "hour",
		"plurals.duration.hours.other":   "hours",
		"plurals.duration.minutes.one":   "minute",
		"plurals.duration.minutes.other": "minutes",
		"plurals.duration.seconds.one":   "second",
		"plurals.duration.seconds.other": "seconds",
	}
	translate := func(key string) string { return translations[key] }
	tests := []struct {
		name     string
		duration time.Duration
		want     string
	}{
		{name: "singular", duration: time.Second, want: "1 second"},
		{name: "seconds", duration: 45 * time.Second, want: "45 seconds"},
		{name: "minutes and seconds", duration: 125 * time.Second, want: "2 minutes 5 seconds"},
		{name: "hours and minutes", duration: 90 * time.Minute, want: "1 hour 30 minutes"},
		{name: "days and hours", duration: 76 * time.Hour, want: "3 days 4 hours"},
		{name: "negative", duration: -time.Second, want: "0 seconds"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := Duration(test.duration, "en", translate); got != test.want {
				t.Fatalf("Duration(%s) = %q, want %q", test.duration, got, test.want)
			}
		})
	}
}

func TestSizeUsesBinaryUnitsAndLocalizedNames(t *testing.T) {
	translations := map[string]string{
		"plurals.size.bytes.one":       "byte",
		"plurals.size.bytes.other":     "bytes",
		"plurals.size.kilobytes.one":   "kilobyte",
		"plurals.size.kilobytes.other": "kilobytes",
		"plurals.size.megabytes.one":   "megabyte",
		"plurals.size.megabytes.other": "megabytes",
		"plurals.size.gigabytes.one":   "gigabyte",
		"plurals.size.gigabytes.other": "gigabytes",
		"plurals.size.terabytes.one":   "terabyte",
		"plurals.size.terabytes.other": "terabytes",
	}
	translate := func(key string) string { return translations[key] }
	tests := []struct {
		value uint64
		want  string
	}{
		{value: 1, want: "1 byte"},
		{value: 512, want: "512 bytes"},
		{value: 1024, want: "1 kilobyte"},
		{value: 2560, want: "2.5 kilobytes"},
		{value: 5 << 30, want: "5 gigabytes"},
	}
	for _, test := range tests {
		if got := Size(test.value, "en", translate); got != test.want {
			t.Errorf("Size(%d) = %q, want %q", test.value, got, test.want)
		}
	}
}

func TestSizeUsesLocalePluralOperands(t *testing.T) {
	tests := []struct {
		name     string
		value    uint64
		category string
	}{
		{name: "zero", value: 0, category: "zero"},
		{name: "one", value: 1, category: "one"},
		{name: "two", value: 2 * 1024, category: "two"},
		{name: "few", value: 3 * 1024, category: "few"},
		{name: "many", value: 11 * 1024, category: "many"},
		{name: "fractional", value: 1536, category: "other"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			selected := ""
			translate := func(key string) string {
				if strings.HasPrefix(key, "plurals.size.") {
					selected = key
				}
				return "unit"
			}
			_ = Size(test.value, "ar", translate)
			if !strings.HasSuffix(selected, "."+test.category) {
				t.Fatalf("Size(%d) selected %q, want category %q", test.value, selected, test.category)
			}
		})
	}
}

func TestCountUsesLocaleGrouping(t *testing.T) {
	if got := Count(12847, "en"); got != "12,847" {
		t.Fatalf("Count(12847, en) = %q, want 12,847", got)
	}
	if got := Count(12847, "de"); got != "12.847" {
		t.Fatalf("Count(12847, de) = %q, want 12.847", got)
	}
}
