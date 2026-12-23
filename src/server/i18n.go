package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	commonI18n "github.com/webappsgo/cassocial/src/common/i18n"
)

// I18N provides internationalization support
type I18N struct {
	defaultLang string
	languages   map[string]map[string]string
	available   map[string]bool
	enabled     bool
}

func decodeLocale(data []byte) (map[string]string, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	translations := make(map[string]string, len(raw))
	for key, value := range raw {
		if key == "meta" {
			continue
		}
		if key == "plurals" {
			var groups map[string]map[string]map[string]string
			if err := json.Unmarshal(value, &groups); err != nil {
				return nil, fmt.Errorf("plural messages must be nested objects: %w", err)
			}
			for family, units := range groups {
				for unit, categories := range units {
					for category, text := range categories {
						translations["plurals."+family+"."+unit+"."+category] = text
					}
				}
			}
			continue
		}
		var text string
		if err := json.Unmarshal(value, &text); err != nil {
			return nil, fmt.Errorf("translation %q must be a string: %w", key, err)
		}
		translations[key] = text
	}
	return translations, nil
}

// NewI18N creates an I18N instance backed only by embedded locale files.
func NewI18N(_ string, defaultLang string) *I18N {
	if defaultLang == "" {
		defaultLang = "en"
	}
	if _, registered := commonI18n.LanguageFor(defaultLang); !registered {
		defaultLang = "en"
	}
	i18n := &I18N{
		defaultLang: defaultLang,
		languages:   make(map[string]map[string]string),
		available:   make(map[string]bool),
		enabled:     false,
	}

	// Load embedded defaults first
	if err := i18n.loadEmbedded(); err != nil {
		fmt.Printf("Failed to load embedded translations: %v\n", err)
	}

	if i18n.languages[i18n.defaultLang] == nil {
		i18n.defaultLang = "en"
	}

	return i18n
}

// SetAvailableLanguages limits runtime selection to the configured locale set.
func (i *I18N) SetAvailableLanguages(languages []string) {
	if len(languages) == 0 {
		return
	}
	allowed := make(map[string]bool, len(languages))
	for _, code := range languages {
		if _, exists := i.languages[code]; exists {
			allowed[code] = true
		}
	}
	allowed["en"] = i.languages["en"] != nil
	if !allowed[i.defaultLang] {
		i.defaultLang = "en"
	}
	for code := range i.languages {
		if !allowed[code] {
			delete(i.languages, code)
		}
	}
	i.available = allowed
}

// loadEmbedded loads translations from the bundled locale files.
func (i *I18N) loadEmbedded() error {
	for _, lang := range commonI18n.LanguageCodes() {
		data, err := commonI18n.Locales.ReadFile("locales/" + lang + ".json")
		if err != nil {
			return fmt.Errorf("read embedded translation %s: %w", lang, err)
		}

		translations, err := decodeLocale(data)
		if err != nil {
			return fmt.Errorf("parse embedded translation %s: %w", lang, err)
		}

		i.languages[lang] = translations
		i.enabled = true
	}

	return nil
}

// Translate translates a key to the specified language.
// If the key is missing from the requested language it falls back to the default language.
// If the key is still not found the key itself is returned.
func (i *I18N) Translate(key, lang string) string {
	if !i.enabled {
		return key
	}

	// Try the requested language first
	if translations, exists := i.languages[lang]; exists {
		if translated, ok := translations[key]; ok {
			return translated
		}
	}

	// Fall back to the default language
	if lang != i.defaultLang {
		if translations, exists := i.languages[i.defaultLang]; exists {
			if translated, ok := translations[key]; ok {
				return translated
			}
		}
	}

	return key
}

// DetectLanguage detects user's preferred language from request
func (i *I18N) DetectLanguage(r *http.Request) string {
	// Check query parameter
	if lang := r.URL.Query().Get("lang"); lang != "" {
		if _, exists := i.languages[lang]; exists {
			return lang
		}
	}

	// Check cookie
	if cookie, err := r.Cookie("lang"); err == nil {
		if _, exists := i.languages[cookie.Value]; exists {
			return cookie.Value
		}
	}

	// Check Accept-Language header
	acceptLang := r.Header.Get("Accept-Language")
	if acceptLang != "" {
		for _, candidate := range acceptedLanguages(acceptLang) {
			code := strings.SplitN(candidate.tag, "-", 2)[0]
			if i.languages[code] != nil && candidate.quality > 0 {
				return code
			}
		}
	}

	return i.defaultLang
}

type acceptedLanguage struct {
	tag     string
	quality float64
}

func acceptedLanguages(header string) []acceptedLanguage {
	var values []acceptedLanguage
	for _, item := range strings.Split(header, ",") {
		parts := strings.Split(item, ";")
		tag := strings.TrimSpace(parts[0])
		if tag == "" || tag == "*" {
			continue
		}
		quality := 1.0
		for _, parameter := range parts[1:] {
			key, value, ok := strings.Cut(strings.TrimSpace(parameter), "=")
			if ok && strings.TrimSpace(key) == "q" {
				parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
				if err != nil || parsed < 0 || parsed > 1 {
					quality = 0
				} else {
					quality = parsed
				}
			}
		}
		values = append(values, acceptedLanguage{tag: tag, quality: quality})
	}
	sort.SliceStable(values, func(a, b int) bool { return values[a].quality > values[b].quality })
	return values
}

// GetAvailableLanguages returns list of available languages
func (i *I18N) GetAvailableLanguages() []string {
	langs := make([]string, 0, len(i.languages))
	for _, language := range commonI18n.Languages() {
		if i.languages[language.Code] != nil {
			langs = append(langs, language.Code)
		}
	}
	return langs
}

// IsRTL checks if a language is right-to-left
func (i *I18N) IsRTL(lang string) bool {
	metadata, registered := commonI18n.LanguageFor(lang)
	return registered && metadata.Direction == "rtl"
}

// GetDirection returns text direction for a language
func (i *I18N) GetDirection(lang string) string {
	if metadata, registered := commonI18n.LanguageFor(lang); registered {
		return metadata.Direction
	}
	return "ltr"
}
