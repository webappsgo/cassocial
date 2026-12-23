package i18n

import (
	"strings"
	"time"
)

// FormatTimeInZone formats a user-facing timestamp with the locale layout and an explicit zone.
func FormatTimeInZone(value time.Time, locale string, zone *time.Location) string {
	return FormatLayoutInZone(value, localizedDateTimeFormat(locale), locale, zone, nil)
}

// FormatLayoutInZone applies localized day periods and digits to an explicit Go time layout.
func FormatLayoutInZone(value time.Time, layout, locale string, zone *time.Location, translate func(string) string) string {
	if zone == nil {
		zone = time.UTC
	}
	formatted := value.In(zone).Format(layout)
	formatted = strings.ReplaceAll(formatted, "AM", localizedDateTimeValue(locale, "format.am", translate))
	formatted = strings.ReplaceAll(formatted, "PM", localizedDateTimeValue(locale, "format.pm", translate))
	digits := []rune(localizedDateTimeValue(locale, "format.digits", translate))
	if len(digits) != 10 {
		return formatted
	}
	var output strings.Builder
	output.Grow(len(formatted))
	for _, character := range formatted {
		if character >= '0' && character <= '9' {
			output.WriteRune(digits[character-'0'])
		} else {
			output.WriteRune(character)
		}
	}
	return output.String()
}

func localizedDateTimeFormat(locale string) string {
	if value := Translate(locale, "format.datetime"); value != "format.datetime" && value != "" {
		return value
	}
	return "January 02, 2006 at 15:04:05 MST"
}

func localizedDateTimeValue(locale, key string, translate func(string) string) string {
	value := Translate(locale, key)
	if translate != nil {
		value = translate(key)
	}
	if value != "" && value != key {
		return value
	}
	switch key {
	case "format.am":
		return "AM"
	case "format.pm":
		return "PM"
	default:
		return "0123456789"
	}
}
