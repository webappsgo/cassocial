package handler

import "net/http"

type componentGalleryData struct {
	BaseTemplateData
	Embedded bool
}

func (rt *Router) serveComponentGallery(w http.ResponseWriter, r *http.Request) {
	base := newBaseData(rt, r)
	if theme := r.URL.Query().Get("theme"); theme == "dark" || theme == "light" || theme == "auto" {
		base.Theme = theme
	}
	if direction := r.URL.Query().Get("dir"); direction == "ltr" || direction == "rtl" {
		base.Direction = direction
	}
	base.MetaTitle = rt.i18n.Translate("debug.components.title", base.Lang)
	base.MetaRobots = "noindex, nofollow"
	renderTemplate(w, "components", componentGalleryData{
		BaseTemplateData: base,
		Embedded:         r.URL.Query().Get("embedded") == "1",
	})
}
