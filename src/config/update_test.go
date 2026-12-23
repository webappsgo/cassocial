package config

import (
	"path/filepath"
	"testing"
)

func TestNormalizeUpdateBranchAliases(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{input: "stable", want: "stable"},
		{input: "beta", want: "beta"},
		{input: "devel", want: "devel"},
		{input: "daily", want: "devel"},
		{input: "rolling", want: "devel"},
		{input: "dev", want: "devel"},
		{input: "development", want: "devel"},
	}
	for _, test := range tests {
		t.Run(test.input, func(t *testing.T) {
			got, err := NormalizeUpdateBranch(test.input)
			if err != nil {
				t.Fatalf("NormalizeUpdateBranch() error = %v", err)
			}
			if got != test.want {
				t.Fatalf("NormalizeUpdateBranch() = %q, want %q", got, test.want)
			}
		})
	}
	if _, err := NormalizeUpdateBranch("unsupported"); err == nil {
		t.Fatal("NormalizeUpdateBranch accepted an unsupported channel")
	}
}

func TestValidateNormalizesAndDefaultsUpdateConfig(t *testing.T) {
	root := t.TempDir()
	cfg, err := LoadWithDirectories(filepath.Join(root, "config"), filepath.Join(root, "data"), filepath.Join(root, "cache"), filepath.Join(root, "log"), filepath.Join(root, "backup"))
	if err != nil {
		t.Fatalf("LoadWithDirectories() error = %v", err)
	}

	cfg.Server.Update.Branch = "development"
	cfg.Server.Update.DeferDays = 365
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() rejected valid update config: %v", err)
	}
	if cfg.Server.Update.Branch != "devel" || cfg.Server.Update.DeferDays != 365 {
		t.Fatalf("valid update config normalized to branch=%q defer_days=%d", cfg.Server.Update.Branch, cfg.Server.Update.DeferDays)
	}

	cfg.Server.Update.Branch = "unsupported"
	cfg.Server.Update.DeferDays = 366
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() rejected invalid values instead of applying defaults: %v", err)
	}
	if cfg.Server.Update.Branch != "stable" || cfg.Server.Update.DeferDays != 0 {
		t.Fatalf("invalid update config defaulted to branch=%q defer_days=%d", cfg.Server.Update.Branch, cfg.Server.Update.DeferDays)
	}
}
