package handler

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server"
)

func (rt *Router) createDeliveryViewCookie(w http.ResponseWriter, r *http.Request, pagePath, value string) error {
	ownerType, ownerID, ok := deliveryViewOwner(r.Context())
	if !ok {
		return errors.New("delivery view owner is unavailable")
	}
	cookieValue, err := rt.db.CreateDeliveryView(r.Context(), ownerType, ownerID, pagePath, value, rt.cfg.Server.Security.EncryptionKey, time.Now().UTC())
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: deliveryViewCookieName(), Value: cookieValue, Path: pagePath, MaxAge: 60,
		HttpOnly: true, Secure: server.IsSecureRequest(r) && !server.IsI2PRequest(r.Context()), SameSite: http.SameSiteStrictMode,
	})
	return nil
}

func (rt *Router) consumeDeliveryViewCookie(w http.ResponseWriter, r *http.Request, pagePath string) (string, bool, error) {
	cookie, err := r.Cookie(deliveryViewCookieName())
	if err != nil {
		return "", false, nil
	}
	defer clearDeliveryViewCookie(w, r, pagePath)
	ownerType, ownerID, ok := deliveryViewOwner(r.Context())
	if !ok {
		return "", false, nil
	}
	return rt.db.ConsumeDeliveryView(r.Context(), cookie.Value, ownerType, ownerID, pagePath, rt.cfg.Server.Security.EncryptionKey, time.Now().UTC())
}

func deliveryViewOwner(ctx context.Context) (string, string, bool) {
	ownerType, typeOK := ctx.Value(server.ContextKeyUserType).(string)
	ownerID, idOK := ctx.Value(server.ContextKeyUserID).(string)
	ownerType = strings.TrimSpace(ownerType)
	ownerID = strings.TrimSpace(ownerID)
	if !typeOK || !idOK || (ownerType != "admin" && ownerType != "user") || ownerID == "" {
		return "", "", false
	}
	return ownerType, ownerID, true
}

func deliveryViewCookieName() string {
	return config.ProjectName + "_delivery"
}

func clearDeliveryViewCookie(w http.ResponseWriter, r *http.Request, pagePath string) {
	http.SetCookie(w, &http.Cookie{
		Name: deliveryViewCookieName(), Value: "", Path: pagePath, MaxAge: -1, Expires: time.Unix(1, 0).UTC(),
		HttpOnly: true, Secure: server.IsSecureRequest(r) && !server.IsI2PRequest(r.Context()), SameSite: http.SameSiteStrictMode,
	})
}
