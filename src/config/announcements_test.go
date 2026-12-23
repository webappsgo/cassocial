package config

import (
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
	invalid = valid
	invalid.Messages = append([]AnnouncementMessage(nil), valid.Messages...)
	invalid.Messages[0].ID = "unsafe,id"
	if err := invalid.Validate(); err == nil {
		t.Fatal("comma in announcement ID was accepted")
	}
	invalid = valid
	invalid.Messages = append([]AnnouncementMessage(nil), valid.Messages...)
	invalid.Messages[0].ID = " release-notice "
	if err := invalid.Validate(); err == nil {
		t.Fatal("surrounding whitespace in announcement ID was accepted")
	}
	invalid = valid
	invalid.Messages = append([]AnnouncementMessage(nil), valid.Messages...)
	invalid.Messages[0].End = "2026-12-03T14:00:00+01:00"
	if err := invalid.Validate(); err == nil {
		t.Fatal("non-UTC announcement timestamp was accepted")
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
