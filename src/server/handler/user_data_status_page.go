package handler

import (
	"net/http"
	"time"

	"github.com/webappsgo/cassocial/src/server/store"
)

type userDataStatusPageData struct {
	BaseTemplateData
	RequestID string
	Request   *store.UserDataRequest
}

func (rt *Router) serveUserDataDeletionStatusPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	data := userDataStatusPageData{BaseTemplateData: newBaseData(rt, r), RequestID: r.PathValue("request_id")}
	data.MetaTitle = data.T("privacy.request.status.title")
	if data.RequestID == "" {
		rt.renderHTTPError(w, r, http.StatusNotFound)
		return
	}
	renderTemplate(w, "user_data_status", data)
}

func (rt *Router) consumeUserDataDeletionStatusPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	if err := r.ParseForm(); err != nil || len(r.PostForm) != 2 || len(r.PostForm["csrf_token"]) != 1 || len(r.PostForm["capability"]) != 1 || r.PostForm.Get("capability") == "" {
		rt.renderHTTPError(w, r, http.StatusBadRequest)
		return
	}
	for field := range r.PostForm {
		if field != "csrf_token" && field != "capability" {
			rt.renderHTTPError(w, r, http.StatusBadRequest)
			return
		}
	}
	requestID := r.PathValue("request_id")
	request, consumed, err := rt.db.ConsumeUserDeletionStatusCapability(r.Context(), requestID, r.PostForm.Get("capability"), time.Now().UTC())
	if err != nil {
		rt.renderHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	if !consumed || request == nil {
		rt.renderHTTPError(w, r, http.StatusNotFound)
		return
	}
	data := userDataStatusPageData{BaseTemplateData: newBaseData(rt, r), RequestID: requestID, Request: request}
	data.MetaTitle = data.T("privacy.request.status.title")
	renderTemplate(w, "user_data_status", data)
}
