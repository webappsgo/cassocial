// Package i18n exposes the embedded locale files for use by other packages.
package i18n

import (
	"embed"
	"encoding/json"
	"strings"
	"sync"

	"golang.org/x/text/language"
)

// Locales holds all bundled JSON translation files from the locales/ directory.
//
//go:embed locales
var Locales embed.FS

var translations sync.Map

// Language describes a shipped locale and the metadata needed to render it.
type Language struct {
	Code             string
	Name             string
	NativeName       string
	Direction        string
	PluralCategories []string
	Required         bool
}

var languageRegistry = []Language{
	{Code: "ar", Name: "Arabic", NativeName: "العربية", Direction: "rtl", PluralCategories: []string{"zero", "one", "two", "few", "many", "other"}, Required: true},
	{Code: "de", Name: "German", NativeName: "Deutsch", Direction: "ltr", PluralCategories: []string{"one", "other"}, Required: true},
	{Code: "en", Name: "English", NativeName: "English", Direction: "ltr", PluralCategories: []string{"one", "other"}, Required: true},
	{Code: "es", Name: "Spanish", NativeName: "Español", Direction: "ltr", PluralCategories: []string{"one", "other"}, Required: true},
	{Code: "fr", Name: "French", NativeName: "Français", Direction: "ltr", PluralCategories: []string{"one", "other"}, Required: true},
	{Code: "it", Name: "Italian", NativeName: "Italiano", Direction: "ltr", PluralCategories: []string{"one", "many", "other"}, Required: true},
	{Code: "ja", Name: "Japanese", NativeName: "日本語", Direction: "ltr", PluralCategories: []string{"other"}},
	{Code: "zh", Name: "Chinese", NativeName: "中文", Direction: "ltr", PluralCategories: []string{"other"}},
}

// Languages returns a copy of the locale registry.
func Languages() []Language {
	result := make([]Language, len(languageRegistry))
	for index, entry := range languageRegistry {
		result[index] = entry
		result[index].PluralCategories = append([]string(nil), entry.PluralCategories...)
	}
	return result
}

// LanguageCodes returns the registered locale codes in stable order.
func LanguageCodes() []string {
	codes := make([]string, len(languageRegistry))
	for index, entry := range languageRegistry {
		codes[index] = entry.Code
	}
	return codes
}

// LanguageFor returns metadata for a registered locale.
func LanguageFor(code string) (Language, bool) {
	for _, entry := range languageRegistry {
		if entry.Code == code {
			entry.PluralCategories = append([]string(nil), entry.PluralCategories...)
			return entry, true
		}
	}
	return Language{}, false
}

// Translate returns the requested locale message, falling back to English and
// then to the key when a locale file or message is unavailable.
func Translate(locale, key string) string {
	code := languageCode(locale)
	if message, ok := localeMessage(code, key); ok {
		return message
	}
	if code != "en" {
		if message, ok := localeMessage("en", key); ok {
			return message
		}
	}
	return key
}

func languageCode(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "en"
	}
	value = strings.SplitN(value, "@", 2)[0]
	value = strings.SplitN(value, ".", 2)[0]
	tag, err := language.Parse(strings.ReplaceAll(value, "_", "-"))
	if err != nil {
		return "en"
	}
	base, _ := tag.Base()
	return strings.ToLower(base.String())
}

func localeMessage(locale, key string) (string, bool) {
	value, loaded := translations.Load(locale)
	if !loaded {
		data, err := Locales.ReadFile("locales/" + locale + ".json")
		if err != nil {
			translations.Store(locale, map[string]string{})
			return "", false
		}
		entries := make(map[string]json.RawMessage)
		if err := json.Unmarshal(data, &entries); err != nil {
			translations.Store(locale, map[string]string{})
			return "", false
		}
		messages := make(map[string]string, len(entries))
		for key, raw := range entries {
			if key == "plurals" {
				var groups map[string]map[string]map[string]string
				if err := json.Unmarshal(raw, &groups); err == nil {
					for family, units := range groups {
						for unit, categories := range units {
							for category, message := range categories {
								messages["plurals."+family+"."+unit+"."+category] = message
							}
						}
					}
				}
				continue
			}
			var message string
			if err := json.Unmarshal(raw, &message); err == nil {
				messages[key] = message
			}
		}
		translations.Store(locale, messages)
		value = messages
	}
	messages, ok := value.(map[string]string)
	if !ok {
		return "", false
	}
	message, ok := messages[key]
	return message, ok
}
