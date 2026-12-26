package config

import (
	"bytes"
	"fmt"
	"log"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestAnnouncementConfigValidation(t *testing.T) {
	valid := AnnouncementConfig{Enabled: true, Messages: []AnnouncementMessage{{
		ID: "release-notice", Type: "info", Title: "Release", Message: "A release is planned.",
		Start: "2026-12-03T12:00:00Z", End: "2026-12-03T13:00:00Z", Dismissible: true,
	}}}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid announcement rejected: %v", err)
	}

	invalid := valid
	invalid.Messages = append(append([]AnnouncementMessage(nil), valid.Messages...), valid.Messages[0])
	if err := invalid.Validate(); err == nil {
		t.Fatal("duplicate announcement ID was accepted")
	}
	for _, id := range []string{"", "Release-notice", "release.notice", "release_notice", strings.Repeat("a", 65)} {
		invalid = valid
		invalid.Messages = append([]AnnouncementMessage(nil), valid.Messages...)
		invalid.Messages[0].ID = id
		if err := invalid.Validate(); err == nil {
			t.Errorf("announcement ID %q was accepted", id)
		}
	}
	invalid = valid
	invalid.Messages = append([]AnnouncementMessage(nil), valid.Messages...)
	invalid.Messages[0].End = "2026-12-03T14:00:00+01:00"
	if err := invalid.Validate(); err == nil {
		t.Fatal("non-UTC announcement timestamp was accepted")
	}
}

func TestAnnouncementConfigDoesNotImposeUnspecifiedMessageLimits(t *testing.T) {
	config := AnnouncementConfig{Enabled: true}
	for index := range 21 {
		config.Messages = append(config.Messages, AnnouncementMessage{
			ID: fmt.Sprintf("notice-%02d", index), Type: "info",
			Start: "2026-12-03T12:00:00Z", End: "2026-12-03T13:00:00Z",
		})
	}
	if err := config.Validate(); err != nil {
		t.Fatalf("valid announcements beyond an undocumented count limit rejected: %v", err)
	}
}

func TestAnnouncementRuntimeValidationAllowsInvalidHandEditedID(t *testing.T) {
	invalid := AnnouncementConfig{Enabled: true, Messages: []AnnouncementMessage{{
		ID: "legacy_id", Type: "warning", Title: "Maintenance", Message: "Scheduled work",
		Start: "2026-12-03T12:00:00Z", End: "2026-12-03T13:00:00Z", Dismissible: true,
	}}}
	if err := invalid.ValidateRuntime(); err != nil {
		t.Fatalf("runtime validation rejected invalid hand-edited ID: %v", err)
	}
	if err := invalid.Validate(); err == nil {
		t.Fatal("save validation accepted invalid announcement ID")
	}
}

func TestAnnouncementRuntimeValidationWarnsOncePerInvalidEntry(t *testing.T) {
	previousOutput := log.Writer()
	var output bytes.Buffer
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(previousOutput) })

	config := AnnouncementConfig{Enabled: true, Messages: []AnnouncementMessage{{
		ID: "legacy_runtime_warning", Type: "info",
		Start: "2026-12-03T12:00:00Z", End: "2026-12-03T13:00:00Z",
	}}}
	for range 2 {
		if err := config.ValidateRuntime(); err != nil {
			t.Fatalf("runtime validation rejected invalid hand-edited ID: %v", err)
		}
	}
	if warnings := strings.Count(output.String(), "web.announcements.messages[1].id"); warnings != 1 {
		t.Fatalf("invalid announcement ID warning count = %d, want 1: %q", warnings, output.String())
	}
}

func TestMarshalWebConfigIncludesAnnouncementList(t *testing.T) {
	cfg := &Config{Web: WebConfig{Announcements: AnnouncementConfig{Enabled: true, Messages: []AnnouncementMessage{{
		ID: "maintenance", Type: "warning", Title: "Maintenance", Message: "Scheduled work",
		Start: "2026-12-03T12:00:00Z", End: "2026-12-03T13:00:00Z", Dismissible: true,
	}}}}}
	data, err := cfg.MarshalWebCommented()
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Web struct {
			Announcements AnnouncementConfig `yaml:"announcements"`
		} `yaml:"web"`
	}
	if err := yaml.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("decode generated web config: %v", err)
	}
	if !decoded.Web.Announcements.Enabled || len(decoded.Web.Announcements.Messages) != 1 || decoded.Web.Announcements.Messages[0].ID != "maintenance" {
		t.Fatalf("generated announcement config = %#v", decoded.Web.Announcements)
	}
}
