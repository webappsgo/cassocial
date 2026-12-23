package main

import (
	"strings"
	"testing"
)

func TestFormatClientResponse(t *testing.T) {
	body := []byte(`{"ok":true,"data":[{"url":"https://one.invalid","code":"one"},{"code":"two","url":"https://two.invalid"}]}`)
	tests := []struct {
		format string
		want   []string
	}{
		{format: "json", want: []string{"\"code\": \"one\"", "\"url\": \"https://two.invalid\""}},
		{format: "plain", want: []string{"- {\"code\":\"one\",\"url\":\"https://one.invalid\"}"}},
		{format: "table", want: []string{"code", "url", "one", "https://two.invalid"}},
	}
	for _, test := range tests {
		t.Run(test.format, func(t *testing.T) {
			formatted, err := formatClientResponse(body, test.format)
			if err != nil {
				t.Fatalf("formatClientResponse: %v", err)
			}
			for _, expected := range test.want {
				if !strings.Contains(formatted, expected) {
					t.Errorf("formatted response %q does not contain %q", formatted, expected)
				}
			}
		})
	}
}

func TestFormatClientResponseRejectsInvalidJSONAndFormat(t *testing.T) {
	if _, err := formatClientResponse([]byte("{"), "json"); err == nil {
		t.Fatal("invalid JSON response was accepted")
	}
	if _, err := formatClientResponse([]byte(`{}`), "xml"); err == nil {
		t.Fatal("unsupported output format was accepted")
	}
	for _, format := range []string{"yaml", "csv"} {
		if _, err := formatClientResponse([]byte(`{}`), format); err == nil {
			t.Errorf("unsupported output format %q was accepted", format)
		}
	}
}

func TestResolveClientOutputFormatPriority(t *testing.T) {
	got, err := resolveClientOutputFormat("json", "yaml", "plain")
	if err != nil || got != "json" {
		t.Fatalf("CLI format = %q, %v; want json", got, err)
	}
	if _, err = resolveClientOutputFormat("", "yaml", "plain"); err == nil {
		t.Fatal("unsupported environment output format was accepted")
	}
	got, err = resolveClientOutputFormat("", "", "")
	if err != nil || got != "table" {
		t.Fatalf("compiled format = %q, %v; want table", got, err)
	}
}

func TestExtractOutputFormatFlags(t *testing.T) {
	args, format, err := extractOutputFormatFlags([]string{"alice", "--output", "json"})
	if err != nil {
		t.Fatalf("extractOutputFormatFlags: %v", err)
	}
	if strings.Join(args, " ") != "alice" || format != "json" {
		t.Fatalf("extracted args/format = %#v/%q, want [alice]/json", args, format)
	}
	for _, args := range [][]string{
		{"alice", "--output"},
		{"alice", "--output="},
		{"alice", "--output", "  "},
	} {
		if _, _, err := extractOutputFormatFlags(args); err == nil {
			t.Errorf("empty or missing format value was accepted for %q", args)
		}
	}
}

func TestRunCLIRejectsFormatAlias(t *testing.T) {
	if code := runCLI([]string{"--format=json", "health"}); code != 2 {
		t.Fatalf("runCLI(--format=json health) = %d, want usage exit 2", code)
	}
}

func TestPrintMutationResponseAcceptsNoContent(t *testing.T) {
	if err := (&client{}).printMutationResponse(nil); err != nil {
		t.Fatalf("printMutationResponse(nil): %v", err)
	}
	if err := (&client{}).printMutationResponse([]byte(" \n")); err != nil {
		t.Fatalf("printMutationResponse(empty body): %v", err)
	}
}

func TestConfiguredColorSettingAcceptsBothSpecForms(t *testing.T) {
	for _, test := range []struct {
		value interface{}
		want  *bool
	}{
		{value: false, want: boolPointer(false)},
		{value: true, want: boolPointer(true)},
		{value: "no", want: boolPointer(false)},
		{value: "yes", want: boolPointer(true)},
		{value: "auto", want: nil},
	} {
		got, err := configuredColorSetting(test.value)
		if err != nil {
			t.Fatalf("configuredColorSetting(%v): %v", test.value, err)
		}
		if (got == nil) != (test.want == nil) || (got != nil && *got != *test.want) {
			t.Errorf("configuredColorSetting(%v) = %v, want %v", test.value, got, test.want)
		}
	}
	if _, err := configuredColorSetting("sometimes"); err == nil {
		t.Fatal("invalid output.color setting was accepted")
	}
}

func TestColorizeTableHeader(t *testing.T) {
	got := colorizeTableHeader("field  value\nstatus healthy", "13")
	want := "\x1b[38;5;13mfield  value\x1b[0m\nstatus healthy"
	if got != want {
		t.Fatalf("colorized table = %q, want %q", got, want)
	}
}

func boolPointer(value bool) *bool {
	return &value
}
