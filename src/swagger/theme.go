package swagger

import (
	"crypto/sha256"
	"fmt"
	"net/http"

	"github.com/webappsgo/cassocial/src/common/theme"
)

// ServeThemeCSS generates Swagger UI overrides from the shared web palette.
func (h *Handler) ServeThemeCSS(w http.ResponseWriter, r *http.Request) {
	css := generatedSwaggerThemeCSS()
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

func generatedSwaggerThemeCSS() string {
	dark, light := theme.ThemePaletteDark, theme.ThemePaletteLight
	return fmt.Sprintf(`html[data-theme="dark"] { color-scheme: dark; --swagger-bg: %s; --swagger-surface: %s; --swagger-text: %s; --swagger-muted: %s; --swagger-border: %s; --swagger-primary: %s; --swagger-success: %s; --swagger-warning: %s; --swagger-error: %s; }
html[data-theme="light"] { color-scheme: light; --swagger-bg: %s; --swagger-surface: %s; --swagger-text: %s; --swagger-muted: %s; --swagger-border: %s; --swagger-primary: %s; --swagger-success: %s; --swagger-warning: %s; --swagger-error: %s; }
@media (prefers-color-scheme: light) { html[data-theme="auto"] { color-scheme: light; --swagger-bg: %s; --swagger-surface: %s; --swagger-text: %s; --swagger-muted: %s; --swagger-border: %s; --swagger-primary: %s; --swagger-success: %s; --swagger-warning: %s; --swagger-error: %s; } }
@media (prefers-color-scheme: dark) { html[data-theme="auto"] { color-scheme: dark; --swagger-bg: %s; --swagger-surface: %s; --swagger-text: %s; --swagger-muted: %s; --swagger-border: %s; --swagger-primary: %s; --swagger-success: %s; --swagger-warning: %s; --swagger-error: %s; } }
body { margin: 0; padding: var(--space-4); background: var(--swagger-bg); color: var(--swagger-text); }
.swagger-ui { color: var(--swagger-text); }
.swagger-ui .topbar { display: none; }
.swagger-ui .info .title, .swagger-ui .opblock-tag, .swagger-ui .opblock .opblock-summary-description, .swagger-ui .parameter__name, .swagger-ui .response-col_status { color: var(--swagger-text); }
.swagger-ui .scheme-container, .swagger-ui .opblock, .swagger-ui .model-box, .swagger-ui .responses-inner { background: var(--swagger-surface); border-color: var(--swagger-border); }
.swagger-ui input, .swagger-ui textarea, .swagger-ui select, .swagger-ui .model-example { background: var(--swagger-bg); color: var(--swagger-text); border-color: var(--swagger-border); }
.swagger-ui .btn { background: var(--swagger-primary); color: var(--swagger-bg); border-color: var(--swagger-primary); }
.swagger-ui .opblock.opblock-get { border-color: var(--swagger-primary); }
.swagger-ui .opblock.opblock-post { border-color: var(--swagger-success); }
.swagger-ui .opblock.opblock-put, .swagger-ui .opblock.opblock-patch { border-color: var(--swagger-warning); }
.swagger-ui .opblock.opblock-delete { border-color: var(--swagger-error); }
.swagger-ui a, .swagger-ui .link { color: var(--swagger-primary); }
.swagger-ui .parameter__type, .swagger-ui .prop-type { color: var(--swagger-muted); }
.swagger-ui :focus-visible { outline: 2px solid var(--swagger-primary); outline-offset: 2px; }
`, dark.Background, dark.Surface, dark.Foreground, dark.Muted, dark.Border, dark.Primary, dark.Success, dark.Warning, dark.Error,
		light.Background, light.Surface, light.Foreground, light.Muted, light.Border, light.Primary, light.Success, light.Warning, light.Error,
		light.Background, light.Surface, light.Foreground, light.Muted, light.Border, light.Primary, light.Success, light.Warning, light.Error,
		dark.Background, dark.Surface, dark.Foreground, dark.Muted, dark.Border, dark.Primary, dark.Success, dark.Warning, dark.Error)
}
