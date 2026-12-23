package format

import (
	"math"
	"strings"
	"time"

	"golang.org/x/text/feature/plural"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
)

type Translate func(string) string

var pluralFormNames = map[plural.Form]string{
	plural.Zero:  "zero",
	plural.One:   "one",
	plural.Two:   "two",
	plural.Few:   "few",
	plural.Many:  "many",
	plural.Other: "other",
}

// Duration renders a duration as at most two localized, human-readable units.
func Duration(value time.Duration, lang string, translate Translate) string {
	seconds := int64(value / time.Second)
	if seconds < 0 {
		seconds = 0
	}
	dayCount, hourCount := seconds/86400, (seconds/3600)%24
	minuteCount, secondCount := (seconds/60)%60, seconds%60
	parts := make([]string, 0, 2)
	switch {
	case dayCount > 0:
		parts = append(parts, durationPart(dayCount, "days", lang, translate))
		if hourCount > 0 {
			parts = append(parts, durationPart(hourCount, "hours", lang, translate))
		}
	case seconds/3600 > 0:
		parts = append(parts, durationPart(seconds/3600, "hours", lang, translate))
		if minuteCount > 0 {
			parts = append(parts, durationPart(minuteCount, "minutes", lang, translate))
		}
	case seconds/60 > 0:
		parts = append(parts, durationPart(seconds/60, "minutes", lang, translate))
		if secondCount > 0 {
			parts = append(parts, durationPart(secondCount, "seconds", lang, translate))
		}
	default:
		parts = append(parts, durationPart(secondCount, "seconds", lang, translate))
	}
	return strings.Join(parts, " ")
}

// CompactDuration returns the machine-oriented uptime form used by health JSON.
func CompactDuration(value time.Duration) string {
	if value < 0 {
		value = 0
	}
	days := int(value.Hours() / 24)
	hours := int(value.Hours()) % 24
	minutes := int(value.Minutes()) % 60
	seconds := int(value.Seconds())
	if days > 0 {
		if hours > 0 && minutes > 0 {
			return message.NewPrinter(language.English).Sprintf("%dd %dh %dm", days, hours, minutes)
		}
		if hours > 0 {
			return message.NewPrinter(language.English).Sprintf("%dd %dh", days, hours)
		}
		if minutes > 0 {
			return message.NewPrinter(language.English).Sprintf("%dd %dm", days, minutes)
		}
		return message.NewPrinter(language.English).Sprintf("%dd", days)
	}
	if hours > 0 {
		if minutes > 0 {
			return message.NewPrinter(language.English).Sprintf("%dh %dm", hours, minutes)
		}
		return message.NewPrinter(language.English).Sprintf("%dh", hours)
	}
	if minutes > 0 {
		return message.NewPrinter(language.English).Sprintf("%dm", minutes)
	}
	return message.NewPrinter(language.English).Sprintf("%ds", seconds)
}

// Size formats bytes with binary units and at most one decimal place.
func Size(value uint64, lang string, translate Translate) string {
	units := []string{"bytes", "kilobytes", "megabytes", "gigabytes", "terabytes"}
	amount := float64(value)
	unitIndex := 0
	for amount >= 1024 && unitIndex < len(units)-1 {
		amount /= 1024
		unitIndex++
	}
	amount = math.Round(amount*10) / 10
	printer := message.NewPrinter(language.Make(lang))
	var number string
	tag := language.Make(lang)
	integer := int(math.Trunc(amount))
	fraction := int(math.Round((amount - float64(integer)) * 10))
	if amount == math.Trunc(amount) {
		number = printer.Sprintf("%d", integer)
	} else {
		number = printer.Sprintf("%.1f", amount)
	}
	visible, withoutTrailingZeros, fractional, trimmedFractional := 0, 0, 0, 0
	if fraction != 0 {
		visible, withoutTrailingZeros = 1, 1
		fractional, trimmedFractional = fraction, fraction
	}
	category := plural.Cardinal.MatchPlural(tag, integer, visible, withoutTrailingZeros, fractional, trimmedFractional)
	unit := translatedUnit(translate, "size", units[unitIndex], category, englishSizeUnit(units[unitIndex], category))
	return number + " " + unit
}

// Count formats an integer using locale-aware grouping.
func Count(value int64, lang string) string {
	return message.NewPrinter(language.Make(lang)).Sprintf("%d", value)
}

func durationPart(count int64, unit, lang string, translate Translate) string {
	printer := message.NewPrinter(language.Make(lang))
	category := plural.Cardinal.MatchPlural(language.Make(lang), int(count), 0, 0, 0, 0)
	label := translatedUnit(translate, "duration", unit, category, englishDurationUnit(unit, category))
	return printer.Sprintf("%d %s", count, label)
}

func translatedUnit(translate Translate, family, unit string, category plural.Form, fallback string) string {
	if translate == nil {
		return fallback
	}
	categoryName := pluralFormNames[category]
	key := "plurals." + family + "." + unit + "." + categoryName
	label := translate(key)
	if label == key {
		fallbackKey := "plurals." + family + "." + unit + ".other"
		label = translate(fallbackKey)
		if label == fallbackKey {
			return fallback
		}
	}
	return label
}

func englishDurationUnit(unit string, category plural.Form) string {
	singular := category == plural.One
	forms := map[string][2]string{
		"days":    {"day", "days"},
		"hours":   {"hour", "hours"},
		"minutes": {"minute", "minutes"},
		"seconds": {"second", "seconds"},
	}
	form := forms[unit]
	if singular {
		return form[0]
	}
	return form[1]
}

func englishSizeUnit(unit string, category plural.Form) string {
	forms := map[string][2]string{
		"bytes":     {"byte", "bytes"},
		"kilobytes": {"kilobyte", "kilobytes"},
		"megabytes": {"megabyte", "megabytes"},
		"gigabytes": {"gigabyte", "gigabytes"},
		"terabytes": {"terabyte", "terabytes"},
	}
	form := forms[unit]
	if category == plural.One {
		return form[0]
	}
	return form[1]
}
