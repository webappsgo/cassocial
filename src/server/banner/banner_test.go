package banner

import (
	"strings"
	"testing"
)

func TestBuildIncludesResolvedServerLines(t *testing.T) {
	result := Build(ServerBannerInfo{
		AppName:         "cassocial",
		Version:         "1.2.3",
		AppMode:         "development [debugging]",
		StartupDatetime: "December 04, 2026 at 18:19:15 EST",
		URLs:            []string{"https://social.example"},
		OnionURL:        "http://hidden.onion",
		I2PURL:          "http://hidden.b32.i2p",
		SetupURL:        "https://social.example/server/admin/setup",
	})
	var lines []string
	for _, group := range result.Groups {
		for _, line := range group {
			lines = append(lines, line.Plain)
		}
	}
	joined := strings.Join(lines, "\n") + "\n" + strings.Join(result.After, "\n")
	for _, expected := range []string{
		"cassocial: 1.2.3",
		"mode: development [debugging]",
		"http://hidden.onion",
		"http://hidden.b32.i2p",
		"https://social.example",
		"started on December 04, 2026 at 18:19:15 EST",
		"Setup URL: https://social.example/server/admin/setup",
	} {
		if !strings.Contains(joined, expected) {
			t.Errorf("server banner missing %q in %q", expected, joined)
		}
	}
	if strings.Contains(joined, "token") {
		t.Fatalf("server banner contains a setup token: %q", joined)
	}
}

func TestBuildKeepsStartupLinesInSpecOrder(t *testing.T) {
	result := Build(ServerBannerInfo{
		AppName:         "cassocial",
		Version:         "1.2.3",
		AppMode:         "production",
		StartupDatetime: "December 04, 2026 at 18:19:15 EST",
		URLs:            []string{"https://social.example", "https://[2001:db8::1]:8443"},
		OnionURL:        "http://hidden.onion",
		I2PURL:          "http://hidden.b32.i2p",
		SMTPAddress:     "127.0.0.1:2525",
		RunUser:         "cassocial",
		RunGroup:        "cassocial",
		GlobalIP:        "2001:db8::10",
		Port:            "8443",
		SetupURL:        "https://social.example/server/admin/setup",
	})

	var lines []string
	for _, group := range result.Groups {
		for _, line := range group {
			lines = append(lines, line.Plain)
		}
	}
	want := []string{
		"cassocial: 1.2.3",
		"mode: production",
		"running as: cassocial cassocial",
		"listening on: [2001:db8::10]:8443",
		"http://hidden.onion",
		"http://hidden.b32.i2p",
		"smtp: 127.0.0.1:2525",
		"https://social.example",
		"https://[2001:db8::1]:8443",
		"started on December 04, 2026 at 18:19:15 EST",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("server banner lines = %#v, want %#v", lines, want)
	}
	if len(result.After) != 1 || result.After[0] != "Setup URL: https://social.example/server/admin/setup" {
		t.Fatalf("first-run banner lines = %#v", result.After)
	}
}

func TestBuildNeverDisclosesAdminToken(t *testing.T) {
	result := Build(ServerBannerInfo{
		AppName:         "cassocial",
		Version:         "1.2.3",
		AppMode:         "production",
		StartupDatetime: "December 04, 2026 at 18:19:15 EST",
		URLs:            []string{"https://social.example"},
		SetupURL:        "https://social.example/server/admin/setup",
	})
	var lines []string
	for _, group := range result.Groups {
		for _, line := range group {
			lines = append(lines, line.Plain)
		}
	}
	if strings.Contains(strings.Join(lines, "\n"), "token") {
		t.Fatalf("server banner disclosed an admin token: %#v", lines)
	}
	if len(result.After) != 1 || result.After[0] != "Setup URL: https://social.example/server/admin/setup" {
		t.Fatalf("post-banner lines = %#v, want setup URL only", result.After)
	}
}
