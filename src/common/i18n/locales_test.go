package i18n

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
)

type localeMetadata struct {
	Language    string   `json:"language"`
	Name        string   `json:"name"`
	NativeName  string   `json:"native_name"`
	Direction   string   `json:"direction"`
	Version     string   `json:"version"`
	Translators []string `json:"translators"`
}

func TestLocaleFilesHaveRequiredMetadataAndKeys(t *testing.T) {
	entries, err := Locales.ReadDir("locales")
	if err != nil {
		t.Fatal(err)
	}

	required := make(map[string]bool)
	for _, language := range Languages() {
		if language.Required {
			required[language.Code] = false
		}
	}
	var englishKeys map[string]json.RawMessage
	locales := make(map[string]map[string]json.RawMessage)

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		code := strings.TrimSuffix(entry.Name(), ".json")
		data, err := Locales.ReadFile("locales/" + entry.Name())
		if err != nil {
			t.Fatalf("read %s: %v", entry.Name(), err)
		}
		var values map[string]json.RawMessage
		if err := json.Unmarshal(data, &values); err != nil {
			t.Fatalf("decode %s: %v", entry.Name(), err)
		}
		values = flattenLocalePluralMessages(t, entry.Name(), values)
		var meta localeMetadata
		if err := json.Unmarshal(values["meta"], &meta); err != nil {
			t.Fatalf("decode %s metadata: %v", entry.Name(), err)
		}
		if meta.Language != code || meta.Name == "" || meta.NativeName == "" || meta.Version == "" {
			t.Errorf("%s has incomplete or mismatched metadata: %+v", entry.Name(), meta)
		}
		if registered, exists := LanguageFor(code); !exists {
			t.Errorf("%s is not present in the locale registry", entry.Name())
		} else if meta.Name != registered.Name || meta.NativeName != registered.NativeName || meta.Direction != registered.Direction {
			t.Errorf("%s metadata does not match registry entry: %+v", entry.Name(), meta)
		}
		if meta.Direction != "ltr" && meta.Direction != "rtl" {
			t.Errorf("%s direction is %q, want ltr or rtl", entry.Name(), meta.Direction)
		}
		delete(values, "meta")
		for key, raw := range values {
			var value string
			if err := json.Unmarshal(raw, &value); err != nil {
				t.Errorf("%s translation %q is not a string: %v", entry.Name(), key, err)
				continue
			}
			if strings.TrimSpace(value) == "" {
				t.Errorf("%s translation %q is empty", entry.Name(), key)
			}
		}
		locales[code] = values
		for _, key := range []string{
			"cli.running_in_mode_label", "cli.banner_running_as_label", "cli.banner_token_label", "cli.banner_admin_token_label",
			"cli.banner_shown_once", "cli.banner_onion_label", "cli.banner_i2p_label",
			"cli.banner_smtp_label", "cli.banner_listening_label", "cli.banner_started_label",
			"cli.banner_setup_url_label", "cli.banner_server_label", "cli.signed_in_as",
		} {
			if _, exists := values[key]; !exists {
				t.Errorf("%s is missing startup banner translation %q", entry.Name(), key)
			}
		}
		if code == "en" {
			englishKeys = values
			for key, want := range map[string]string{
				"cli.running_in_mode_label":    "mode",
				"cli.banner_running_as_label":  "running as",
				"cli.banner_listening_label":   "listening on",
				"cli.banner_token_label":       "token",
				"cli.banner_admin_token_label": "token",
				"cli.banner_shown_once":        "shown once",
				"cli.banner_started_label":     "started on",
			} {
				var got string
				if err := json.Unmarshal(values[key], &got); err != nil || got != want {
					t.Errorf("English banner label %q = %q, want %q", key, got, want)
				}
			}
		}
		if _, ok := required[code]; ok {
			required[code] = true
		}
	}

	for code, present := range required {
		if !present {
			t.Errorf("required locale %q is missing", code)
		}
	}
	if len(locales) != len(Languages()) {
		t.Errorf("embedded locale count = %d, registry count = %d", len(locales), len(Languages()))
	}
	if englishKeys == nil {
		t.Fatal("English source locale is missing")
	}
	for _, key := range []string{"update.available", "update.now", "update.later"} {
		if _, ok := englishKeys[key]; !ok {
			t.Errorf("English source locale is missing %q", key)
		}
	}
	for _, key := range []string{"format.date", "format.time", "format.datetime", "format.am", "format.pm", "format.digits"} {
		if _, ok := englishKeys[key]; !ok {
			t.Errorf("English source locale is missing date/time format key %q", key)
		}
	}

	for code, values := range locales {
		for _, key := range []string{"format.date", "format.time", "format.datetime", "format.am", "format.pm", "format.digits"} {
			if _, ok := values[key]; !ok {
				t.Errorf("locale %s is missing date/time format key %q", code, key)
			}
		}
		if digits, ok := values["format.digits"]; ok {
			var localizedDigits string
			if err := json.Unmarshal(digits, &localizedDigits); err != nil || len([]rune(localizedDigits)) != 10 {
				t.Errorf("locale %s format.digits must contain ten digits", code)
			}
		}
		validatePluralCategories(t, code, values)
		if code == "en" {
			continue
		}
		englishMessages := localeMessageKeys(englishKeys)
		localizedMessages := localeMessageKeys(values)
		for key := range englishMessages {
			if _, ok := localizedMessages[key]; !ok {
				t.Errorf("locale %s is missing English message key %q", code, key)
			}
		}
		for key := range localizedMessages {
			if _, ok := englishMessages[key]; !ok {
				t.Errorf("locale %s has orphan message key %q", code, key)
			}
		}
		for key, english := range englishKeys {
			localized, ok := values[key]
			if !ok {
				continue
			}
			var source, translation string
			if err := json.Unmarshal(english, &source); err != nil {
				continue
			}
			if err := json.Unmarshal(localized, &translation); err != nil {
				continue
			}
			if fmt.Sprint(placeholders(source)) != fmt.Sprint(placeholders(translation)) {
				t.Errorf("locale %s key %q has mismatched placeholders", code, key)
			}
		}
	}
}

func TestLocaleRegistryAndEmbeddedFilesHaveTheSameCodes(t *testing.T) {
	entries, err := Locales.ReadDir("locales")
	if err != nil {
		t.Fatal(err)
	}
	registered := make(map[string]bool)
	for _, language := range Languages() {
		registered[language.Code] = true
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		code := strings.TrimSuffix(entry.Name(), ".json")
		if !registered[code] {
			t.Errorf("locale file %s has no registry entry", entry.Name())
		}
		delete(registered, code)
	}
	for code := range registered {
		t.Errorf("registered locale %q has no embedded file", code)
	}
}

func flattenLocalePluralMessages(t *testing.T, filename string, values map[string]json.RawMessage) map[string]json.RawMessage {
	t.Helper()
	pluralRaw, ok := values["plurals"]
	if !ok {
		return values
	}
	delete(values, "plurals")
	var families map[string]map[string]map[string]string
	if err := json.Unmarshal(pluralRaw, &families); err != nil {
		t.Fatalf("decode %s plural messages: %v", filename, err)
	}
	for family, units := range families {
		for unit, categories := range units {
			for category, message := range categories {
				encoded, err := json.Marshal(message)
				if err != nil {
					t.Fatalf("encode %s plural message: %v", filename, err)
				}
				values["plurals."+family+"."+unit+"."+category] = encoded
			}
		}
	}
	return values
}

func localeMessageKeys(values map[string]json.RawMessage) map[string]struct{} {
	keys := make(map[string]struct{}, len(values))
	for key := range values {
		parts := strings.Split(key, ".")
		if len(parts) == 4 && parts[0] == "plurals" {
			key = strings.Join(parts[:3], ".")
		}
		keys[key] = struct{}{}
	}
	return keys
}

func validatePluralCategories(t *testing.T, code string, values map[string]json.RawMessage) {
	t.Helper()
	metadata, registered := LanguageFor(code)
	if !registered {
		t.Errorf("locale %s is not registered", code)
		return
	}
	required := make(map[string]bool, len(metadata.PluralCategories))
	for _, category := range metadata.PluralCategories {
		required[category] = true
	}
	actual := make(map[string]map[string]bool)
	for key := range values {
		parts := strings.Split(key, ".")
		if len(parts) != 4 || parts[0] != "plurals" {
			continue
		}
		message := strings.Join(parts[:3], ".")
		if actual[message] == nil {
			actual[message] = make(map[string]bool)
		}
		actual[message][parts[3]] = true
	}
	for message, categories := range actual {
		for category := range required {
			if !categories[category] {
				t.Errorf("locale %s plural message %q is missing category %q", code, message, category)
			}
		}
		for category := range categories {
			if !required[category] && (category != "zero" || code == "ar") {
				t.Errorf("locale %s plural message %q has orphan category %q", code, message, category)
			}
		}
		if !categories["other"] {
			t.Errorf("locale %s plural message %q is missing required category other", code, message)
		}
	}
}

func TestTranslateUsesRegionalLocaleAndEnglishFallback(t *testing.T) {
	if got := Translate("es_ES.UTF-8", "cli.signed_in_as"); got != "Sesión iniciada como" {
		t.Errorf("Translate(es_ES.UTF-8) = %q", got)
	}
	if got := Translate("unsupported", "cli.signed_in_as"); got != "Signed in as" {
		t.Errorf("Translate(unsupported) = %q, want English fallback", got)
	}
	if got := Translate("en", "missing.translation.key"); got != "missing.translation.key" {
		t.Errorf("Translate(missing) = %q, want key fallback", got)
	}
}

var placeholderPattern = regexp.MustCompile(`\{[A-Za-z_][A-Za-z0-9_]*\}`)

func placeholders(value string) []string {
	values := placeholderPattern.FindAllString(value, -1)
	sort.Strings(values)
	return values
}
