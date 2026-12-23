package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
)

func TestAdminI2PPageRendersValidatedSettings(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.Server.AdminPath = "admin"
	router.cfg.Server.I2P = config.DefaultI2PConfig()
	request := httptest.NewRequest(http.MethodGet, "/server/admin/network/i2p", nil)
	recorder := httptest.NewRecorder()
	router.serveAdminI2P(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d", recorder.Code)
	}
	for _, expected := range []string{"I2P eepsite", "Enable the I2P eepsite", "External SAM address", "Bootstrap timeout", "csrf_token"} {
		if !strings.Contains(recorder.Body.String(), expected) {
			t.Errorf("page is missing %q", expected)
		}
	}
}

func TestSaveAdminI2PSettings(t *testing.T) {
	router := newTestRouter(t)
	router.cfg.ConfigDir = t.TempDir()
	form := "enabled=on&sam_address=127.0.0.1%3A7656&virtual_port=80&inbound_length=3&outbound_length=3&inbound_quantity=5&outbound_quantity=5&signature_type=7&bootstrap_timeout=300"
	request := httptest.NewRequest(http.MethodPost, "/server/admin/network/i2p", strings.NewReader(form))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()
	router.saveAdminI2P(recorder, request)
	if recorder.Code != http.StatusSeeOther {
		t.Fatalf("status = %d body=%s", recorder.Code, recorder.Body.String())
	}
	if !router.cfg.Server.I2P.Enabled {
		t.Fatal("I2P setting was not saved")
	}
	if err := router.cfg.Server.I2P.Validate(); err != nil {
		t.Fatalf("saved I2P config is invalid: %v", err)
	}
}

func TestI2PConfigRejectsInvalidSAMAddress(t *testing.T) {
	router := newTestRouter(t)
	value := config.DefaultI2PConfig()
	value.SAMAddress = "not-a-host-port"
	if err := router.saveI2PConfig(value); err == nil {
		t.Fatal("invalid SAM address was accepted")
	}
}

func TestSaveAdminI2PRejectsInvalidBooleanFormValues(t *testing.T) {
	router := newTestRouter(t)
	for _, form := range []string{
		"enabled=maybe&virtual_port=80&inbound_length=3&outbound_length=3&inbound_quantity=5&outbound_quantity=5&signature_type=7&bootstrap_timeout=300",
		"enabled=on&expose=maybe&virtual_port=80&inbound_length=3&outbound_length=3&inbound_quantity=5&outbound_quantity=5&signature_type=7&bootstrap_timeout=300",
	} {
		request := httptest.NewRequest(http.MethodPost, "/server/admin/network/i2p", strings.NewReader(form))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		recorder := httptest.NewRecorder()
		router.saveAdminI2P(recorder, request)
		if recorder.Code != http.StatusBadRequest {
			t.Errorf("form %q returned %d, want 400", form, recorder.Code)
		}
	}
}
