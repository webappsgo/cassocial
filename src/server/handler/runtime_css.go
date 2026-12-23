package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"math"
	"net/http"
	"regexp"
	"strings"
	"sync"

	"github.com/webappsgo/cassocial/src/config"
)

var accentPattern = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
var accentWarning sync.Once

type accentColor struct {
	r, g, b int
	hex     string
}

func parseAccent(value string) (int, int, int) {
	var red, green, blue int
	_, _ = fmt.Sscanf(value, "#%02x%02x%02x", &red, &green, &blue)
	return red, green, blue
}

func adjustAccent(red, green, blue int, backgroundLuminance float64, dark bool) accentColor {
	hue, saturation, lightness := rgbToHSL(float64(red)/255, float64(green)/255, float64(blue)/255)
	base := [3]int{red, green, blue}
	if contrastRatio(base, backgroundLuminance) >= 4.5 {
		return makeAccent(base)
	}
	for step := 1; step <= 100; step++ {
		adjustedLightness := lightness + float64(step)/100
		if !dark {
			adjustedLightness = lightness - float64(step)/100
		}
		if adjustedLightness < 0 || adjustedLightness > 1 {
			break
		}
		candidate := hslToRGB(hue, saturation, adjustedLightness)
		if contrastRatio(candidate, backgroundLuminance) >= 4.5 {
			return makeAccent(candidate)
		}
	}
	return makeAccent(base)
}

func makeAccent(rgb [3]int) accentColor {
	return accentColor{r: rgb[0], g: rgb[1], b: rgb[2], hex: fmt.Sprintf("#%02x%02x%02x", rgb[0], rgb[1], rgb[2])}
}

func rgbToHSL(red, green, blue float64) (float64, float64, float64) {
	maximum := math.Max(red, math.Max(green, blue))
	minimum := math.Min(red, math.Min(green, blue))
	lightness := (maximum + minimum) / 2
	if maximum == minimum {
		return 0, 0, lightness
	}
	delta := maximum - minimum
	saturation := delta / (1 - math.Abs(2*lightness-1))
	var hue float64
	switch maximum {
	case red:
		hue = math.Mod((green-blue)/delta, 6)
	case green:
		hue = (blue-red)/delta + 2
	default:
		hue = (red-green)/delta + 4
	}
	hue *= 60
	if hue < 0 {
		hue += 360
	}
	return hue, saturation, lightness
}

func hslToRGB(hue, saturation, lightness float64) [3]int {
	chroma := (1 - math.Abs(2*lightness-1)) * saturation
	x := chroma * (1 - math.Abs(math.Mod(hue/60, 2)-1))
	match := lightness - chroma/2
	var red, green, blue float64
	switch {
	case hue < 60:
		red, green = chroma, x
	case hue < 120:
		red, green = x, chroma
	case hue < 180:
		green, blue = chroma, x
	case hue < 240:
		green, blue = x, chroma
	case hue < 300:
		red, blue = x, chroma
	default:
		red, blue = chroma, x
	}
	return [3]int{int(math.Round((red + match) * 255)), int(math.Round((green + match) * 255)), int(math.Round((blue + match) * 255))}
}

func contrastRatio(rgb [3]int, backgroundLuminance float64) float64 {
	linear := func(value int) float64 {
		channel := float64(value) / 255
		if channel <= 0.04045 {
			return channel / 12.92
		}
		return math.Pow((channel+0.055)/1.055, 2.4)
	}
	luminance := 0.2126*linear(rgb[0]) + 0.7152*linear(rgb[1]) + 0.0722*linear(rgb[2])
	if luminance < backgroundLuminance {
		return (backgroundLuminance + 0.05) / (luminance + 0.05)
	}
	return (luminance + 0.05) / (backgroundLuminance + 0.05)
}

func runtimeStylesheet(settings config.WebUINotificationsConfig, accent string) ([]byte, string) {
	position := settings.Position
	if position == "" {
		position = "top-right"
	}
	blockStart, blockEnd := "1rem", "auto"
	inlineStart, inlineEnd := "auto", "1rem"
	if strings.HasPrefix(position, "bottom-") {
		blockStart, blockEnd = "auto", "1rem"
	}
	if strings.HasSuffix(position, "-left") {
		inlineStart, inlineEnd = "1rem", "auto"
	}
	accentRules := ""
	if accent != "" {
		if accentPattern.MatchString(accent) {
			red, green, blue := parseAccent(accent)
			dark := adjustAccent(red, green, blue, 0.0238, true)
			light := adjustAccent(red, green, blue, 1, false)
			accentRules = fmt.Sprintf(`
  :root { --color-primary: %s; --color-primary-bg: rgba(%d, %d, %d, 0.15); }
  html.theme-light { --color-primary: %s; --color-primary-bg: rgba(%d, %d, %d, 0.12); }
  @media (prefers-color-scheme: light) {
    html.theme-auto { --color-primary: %s; --color-primary-bg: rgba(%d, %d, %d, 0.12); }
  }
`, dark.hex, dark.r, dark.g, dark.b, light.hex, light.r, light.g, light.b, light.hex, light.r, light.g, light.b)
		} else {
			accentWarning.Do(func() { log.Printf("WARN: invalid web.ui.accent; using built-in color") })
		}
	}
	content := []byte(fmt.Sprintf(`@layer tokens {
  :root {
    --toast-duration: %ds;
    --toast-duration-warning: %ds;
    --toast-inset-block-start: %s;
    --toast-inset-block-end: %s;
    --toast-inset-inline-start: %s;
    --toast-inset-inline-end: %s;
  }
%s
}
`, settings.Duration, settings.WarningDuration, blockStart, blockEnd, inlineStart, inlineEnd, accentRules))
	digest := sha256.Sum256(content)
	return content, hex.EncodeToString(digest[:])
}

func runtimeStylesheetURL(settings config.WebUINotificationsConfig, accent string) string {
	_, configStamp := runtimeStylesheet(settings, accent)
	return "/static/css/runtime.css?v=" + assetStamp() + "-" + configStamp
}

func (rt *Router) serveRuntimeStylesheet(w http.ResponseWriter, r *http.Request) {
	content, configStamp := runtimeStylesheet(rt.cfg.Server.Notifications.WebUI, rt.cfg.Web.UI.Accent)
	stamp := assetStamp() + "-" + configStamp
	etag := `"` + stamp + `"`
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("ETag", etag)
	if r.URL.Query().Get("v") == stamp {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	_, _ = w.Write(content)
}
