package service

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func TestValidateClusterPublicURLPinsPublicDNSAndProbesHealth(t *testing.T) {
	var lookedUp string
	var probed url.URL
	var pinned netip.Addr
	got, err := validateClusterPublicURL(
		context.Background(),
		"HTTPS://Node.Example.com",
		func(_ context.Context, host string) ([]netip.Addr, error) {
			lookedUp = host
			return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("2606:4700:4700::1111")}, nil
		},
		func(_ context.Context, target url.URL, address netip.Addr) error {
			probed = target
			pinned = address
			return nil
		},
	)
	if err != nil {
		t.Fatalf("validate cluster public URL: %v", err)
	}
	if lookedUp != "node.example.com" || got != "https://node.example.com" {
		t.Fatalf("resolved URL = %q, host = %q", got, lookedUp)
	}
	if probed.Host != "node.example.com" || probed.Path != "" || pinned != netip.MustParseAddr("8.8.8.8") {
		t.Fatalf("health probe target = %#v, pinned address = %s", probed, pinned)
	}
}

func TestValidateClusterPublicURLRejectsUnsafeOrigins(t *testing.T) {
	for _, value := range []string{
		"http://node.example.com",
		"https://user@node.example.com",
		"https://node.example.com/healthz",
		"https://node.example.com?next=example.com",
		"https://node.example.com#fragment",
		"https://127.0.0.1",
		"https://localhost",
		"https://node.internal",
	} {
		t.Run(value, func(t *testing.T) {
			called := false
			_, err := validateClusterPublicURL(
				context.Background(), value,
				func(context.Context, string) ([]netip.Addr, error) {
					called = true
					return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
				},
				func(context.Context, url.URL, netip.Addr) error { return nil },
			)
			if err == nil {
				t.Fatal("unsafe cluster URL was accepted")
			}
			if called {
				t.Fatal("unsafe cluster URL triggered DNS resolution")
			}
		})
	}
}

func TestValidateClusterPublicURLRejectsPrivateDNSAnswerAndProbeFailure(t *testing.T) {
	probeCalled := false
	_, err := validateClusterPublicURL(
		context.Background(), "https://node.example.com",
		func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("10.0.0.4")}, nil
		},
		func(context.Context, url.URL, netip.Addr) error { probeCalled = true; return nil },
	)
	if err == nil || probeCalled {
		t.Fatalf("private DNS answer: error = %v, probe called = %t", err, probeCalled)
	}

	wantErr := errors.New("health failed")
	_, err = validateClusterPublicURL(
		context.Background(), "https://node.example.com:8443",
		func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
		},
		func(_ context.Context, target url.URL, address netip.Addr) error {
			if target.Host != "node.example.com:8443" || address != netip.MustParseAddr("8.8.8.8") {
				t.Fatalf("probe received host %q and address %s", target.Host, address)
			}
			return wantErr
		},
	)
	if err == nil || !strings.Contains(err.Error(), wantErr.Error()) {
		t.Fatalf("probe error = %v, want wrapped health failure", err)
	}
}

func TestValidateClusterPublicURLRejectsEmptyDNSResults(t *testing.T) {
	_, err := validateClusterPublicURL(
		context.Background(), "https://node.example.com",
		func(context.Context, string) ([]netip.Addr, error) { return nil, nil },
		func(context.Context, url.URL, netip.Addr) error {
			t.Fatal("health probe ran without an address")
			return nil
		},
	)
	if err == nil {
		t.Fatal("empty DNS result was accepted")
	}
}

func TestProbeClusterNodeHealthUsesPinnedTLSAndRejectsRedirects(t *testing.T) {
	t.Run("healthy response keeps the URL host while dialing the pinned address", func(t *testing.T) {
		requestHost := ""
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requestHost = r.Host
			if r.URL.Path != "/server/healthz" {
				t.Errorf("health path = %q", r.URL.Path)
			}
			if r.Header.Get("Accept") != "application/json" {
				t.Errorf("Accept = %q", r.Header.Get("Accept"))
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"healthy"}`))
		}))
		defer server.Close()

		serverURL, err := url.Parse(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		serverURL.Host = "example.com:" + serverURL.Port()
		serverURL.Path = "/"
		serverTLS := server.Client().Transport.(*http.Transport).TLSClientConfig
		if err := probeClusterNodeHealthWithTLSConfig(
			context.Background(), *serverURL, netip.MustParseAddr("127.0.0.1"), serverTLS,
		); err != nil {
			t.Fatalf("probe healthy TLS node: %v", err)
		}
		if requestHost != serverURL.Host {
			t.Fatalf("request Host = %q, want %q", requestHost, serverURL.Host)
		}
	})

	t.Run("redirect is not followed", func(t *testing.T) {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://localhost/redirected", http.StatusFound)
		}))
		defer server.Close()

		serverURL, err := url.Parse(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		serverURL.Host = "example.com:" + serverURL.Port()
		serverTLS := server.Client().Transport.(*http.Transport).TLSClientConfig
		err = probeClusterNodeHealthWithTLSConfig(
			context.Background(), *serverURL, netip.MustParseAddr("127.0.0.1"), serverTLS,
		)
		if err == nil || !strings.Contains(err.Error(), "HTTP 302") {
			t.Fatalf("redirect probe error = %v, want HTTP 302", err)
		}
	})
}
