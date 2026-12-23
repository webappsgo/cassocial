package handler

import (
	"net/http"
	"sort"
	"strings"

	"github.com/webappsgo/cassocial/src/config"
)

func (rt *Router) brandingText(value config.LocalizedText, language string) string {
	if value.Values == nil {
		return value.Scalar
	}
	language = strings.ToLower(strings.TrimSpace(language))
	if text, exists := value.Values[language]; exists {
		return text
	}
	defaultLanguage := strings.ToLower(strings.TrimSpace(rt.cfg.Server.I18N.DefaultLanguage))
	if text, exists := value.Values[defaultLanguage]; exists {
		return text
	}
	if text, exists := value.Values["en"]; exists {
		return text
	}
	for _, code := range value.Order {
		if text, exists := value.Values[code]; exists {
			return text
		}
	}
	if len(value.Values) == 0 {
		return ""
	}
	languages := make([]string, 0, len(value.Values))
	for code := range value.Values {
		languages = append(languages, code)
	}
	sort.Strings(languages)
	return value.Values[languages[0]]
}

func (rt *Router) brandingTextForRequest(value config.LocalizedText, r *http.Request) string {
	return rt.brandingText(value, rt.i18n.DetectLanguage(r))
}
