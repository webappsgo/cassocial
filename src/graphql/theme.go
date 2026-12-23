package graphql

import (
	"crypto/sha256"
	"fmt"
	"net/http"

	"github.com/webappsgo/cassocial/src/common/theme"
)

// ServeThemeCSS generates GraphiQL overrides from the shared web palette.
func ServeThemeCSS(w http.ResponseWriter, r *http.Request) {
	css := generatedGraphQLThemeCSS()
	hash := sha256.Sum256([]byte(css))
	etag := fmt.Sprintf("\"%x\"", hash[:])
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	_, _ = w.Write([]byte(css))
}

func generatedGraphQLThemeCSS() string {
	dark, light := theme.ThemePaletteDark, theme.ThemePaletteLight
	return fmt.Sprintf(`html[data-theme="dark"] { color-scheme: dark; --graphql-bg: %s; --graphql-surface: %s; --graphql-text: %s; --graphql-muted: %s; --graphql-border: %s; --graphql-primary: %s; --graphql-success: %s; --graphql-error: %s; }
html[data-theme="light"] { color-scheme: light; --graphql-bg: %s; --graphql-surface: %s; --graphql-text: %s; --graphql-muted: %s; --graphql-border: %s; --graphql-primary: %s; --graphql-success: %s; --graphql-error: %s; }
@media (prefers-color-scheme: light) { html[data-theme="auto"] { color-scheme: light; --graphql-bg: %s; --graphql-surface: %s; --graphql-text: %s; --graphql-muted: %s; --graphql-border: %s; --graphql-primary: %s; --graphql-success: %s; --graphql-error: %s; } }
@media (prefers-color-scheme: dark) { html[data-theme="auto"] { color-scheme: dark; --graphql-bg: %s; --graphql-surface: %s; --graphql-text: %s; --graphql-muted: %s; --graphql-border: %s; --graphql-primary: %s; --graphql-success: %s; --graphql-error: %s; } }
.graphiql-container { min-height: 70vh; background: var(--graphql-bg) !important; color: var(--graphql-text) !important; }
.graphiql-container, .graphiql-container * { border-color: var(--graphql-border); }
.graphiql-container .toolbar, .graphiql-container .doc-explorer, .graphiql-container .history-pane, .graphiql-container .variable-editor, .graphiql-container .result-window { background: var(--graphql-surface) !important; color: var(--graphql-text) !important; }
.graphiql-container .CodeMirror, .graphiql-container .CodeMirror-gutters { background: var(--graphql-bg) !important; color: var(--graphql-text) !important; }
.graphiql-container .CodeMirror-gutters { background: var(--graphql-surface) !important; }
.graphiql-container .execute-button { background: var(--graphql-success) !important; color: var(--graphql-bg) !important; }
.graphiql-container .toolbar-button, .graphiql-container button { background: var(--graphql-surface) !important; color: var(--graphql-text) !important; }
.graphiql-container a, .graphiql-container .doc-explorer-title { color: var(--graphql-primary) !important; }
.graphiql-container .error, .graphiql-container .cm-s-default .cm-error { color: var(--graphql-error) !important; }
.graphiql-container .CodeMirror-focused { outline: 2px solid var(--graphql-primary); outline-offset: 2px; }
`, dark.Background, dark.Surface, dark.Foreground, dark.Muted, dark.Border, dark.Primary, dark.Success, dark.Error,
		light.Background, light.Surface, light.Foreground, light.Muted, light.Border, light.Primary, light.Success, light.Error,
		light.Background, light.Surface, light.Foreground, light.Muted, light.Border, light.Primary, light.Success, light.Error,
		dark.Background, dark.Surface, dark.Foreground, dark.Muted, dark.Border, dark.Primary, dark.Success, dark.Error)
}
