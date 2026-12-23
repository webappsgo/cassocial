package handler

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFormReplayGuardTargetsRegisteredHTMLFormsOnly(t *testing.T) {
	router := newTestRouter(t)
	router.SetupRoutes()
	request := httptest.NewRequest(http.MethodPost, "/server/contact", nil)
	if !router.isFormSubmissionRoute(request) {
		t.Fatal("registered public contact form was not recognized")
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", nil)
	if router.isFormSubmissionRoute(request) {
		t.Fatal("API route was classified as a browser form")
	}
	if !isExternalIdentityPost("/server/auth/saml/{provider}/acs") {
		t.Fatal("SAML ACS POST was not excluded from browser form handling")
	}
}

func TestFormGuardFingerprintsCanonicalFormValues(t *testing.T) {
	router := newTestRouter(t)
	router.SetupRoutes()
	var fingerprints [][32]byte
	handler := router.limitFormBodyMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm() error = %v", err)
			return
		}
		fingerprint, err := submitRequestFingerprint(r)
		if err != nil {
			t.Errorf("submitRequestFingerprint() error = %v", err)
			return
		}
		fingerprints = append(fingerprints, fingerprint)
	}))
	for _, body := range []string{"first=1&second=2", "second=2&first=1", "first=changed&second=2"} {
		request := httptest.NewRequest(http.MethodPost, "/server/contact", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		handler.ServeHTTP(httptest.NewRecorder(), request)
	}
	if len(fingerprints) != 3 {
		t.Fatalf("captured %d fingerprints, want 3", len(fingerprints))
	}
	if fingerprints[0] != fingerprints[1] {
		t.Fatal("equivalent form values with different field order produced different fingerprints")
	}
	if fingerprints[0] == fingerprints[2] {
		t.Fatal("different form values produced the same fingerprint")
	}
}

func TestMultipartReplayFingerprintIgnoresBoundary(t *testing.T) {
	router := newTestRouter(t)
	router.SetupRoutes()
	var fingerprints [][32]byte
	handler := router.limitFormBodyMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(64 << 10); err != nil {
			t.Errorf("ParseMultipartForm() error = %v", err)
			return
		}
		defer func() {
			if r.MultipartForm != nil {
				_ = r.MultipartForm.RemoveAll()
			}
		}()
		fingerprint, err := submitRequestFingerprint(r)
		if err != nil {
			t.Errorf("submitRequestFingerprint() error = %v", err)
			return
		}
		fingerprints = append(fingerprints, fingerprint)
	}))
	for index := 0; index < 2; index++ {
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		if err := writer.WriteField("message", "same value"); err != nil {
			t.Fatal(err)
		}
		file, err := writer.CreateFormFile("attachment", "note.txt")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write([]byte("same file")); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "/server/contact", bytes.NewReader(body.Bytes()))
		request.Header.Set("Content-Type", writer.FormDataContentType())
		handler.ServeHTTP(httptest.NewRecorder(), request)
	}
	if len(fingerprints) != 2 {
		t.Fatalf("captured %d multipart fingerprints, want 2", len(fingerprints))
	}
	if fingerprints[0] != fingerprints[1] {
		t.Fatal("equivalent multipart submissions with different boundaries produced different fingerprints")
	}
}

func TestFormBodyLimitRejectsOversizedBrowserForms(t *testing.T) {
	router := newTestRouter(t)
	router.SetupRoutes()
	handler := router.limitFormBodyMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		}
	}))
	request := httptest.NewRequest(http.MethodPost, "/server/contact", strings.NewReader(strings.Repeat("x", submitReplayMaxForm+1)))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized form status = %d, want %d", response.Code, http.StatusRequestEntityTooLarge)
	}
}
