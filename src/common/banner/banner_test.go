package banner

import (
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/webappsgo/cassocial/src/common/output"
)

func TestRenderUsesResponsiveLayouts(t *testing.T) {
	colorOff := false
	output.Configure(&colorOff, nil, nil)
	t.Cleanup(func() { output.Configure(nil, nil, nil) })
	banner := Banner{
		Groups: [][]Line{
			{{Plain: "Cassocial · 1.0", Fancy: "🚀 Cassocial · 📦 1.0"}},
			{{Icon: "🔒", Plain: "Running in mode: production"}},
			{{Icon: "📡", Plain: "Listening on https://example.test"}},
		},
		Micro: "Cassocial https://example.test",
		After: []string{"Setup URL: https://example.test/setup"},
	}
	tests := []struct {
		name  string
		width int
		plain bool
		want  string
		avoid string
	}{
		{"plain", 100, true, "Cassocial · 1.0", "🚀"},
		{"small", 39, false, "Cassocial https://example.test", "Running in mode"},
		{"medium", 59, false, "Running in mode: production", "🚀"},
		{"large", 79, false, "🚀 Cassocial · 📦 1.0", "╭"},
		{"x-large", 100, false, "╭", ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := renderAt(banner, test.width, test.plain)
			if !strings.Contains(got, test.want) {
				t.Fatalf("renderAt() missing %q:\n%s", test.want, got)
			}
			if test.avoid != "" && strings.Contains(got, test.avoid) {
				t.Fatalf("renderAt() contains %q:\n%s", test.avoid, got)
			}
			if !strings.Contains(got, "Setup URL: https://example.test/setup\n") {
				t.Fatalf("after lines are missing:\n%s", got)
			}
		})
	}
}

func TestRenderBoxFallsBackWhenLineDoesNotFit(t *testing.T) {
	b := Banner{Groups: [][]Line{{{Icon: "📡", Plain: "Listening on https://example.test/a-very-long-hostname-that-does-not-fit-in-a-terminal-window"}}}}
	got := renderAt(b, 80, false)
	if strings.Contains(got, "╭") || !strings.Contains(got, "📡") {
		t.Fatalf("long line box fallback = %q", got)
	}
}

func TestRenderSmallWrapsURLAndPrintsGeneratedTokenWithoutLabel(t *testing.T) {
	got := renderAt(Banner{Micro: "Cassocial https://social.example", MicroToken: "adm_123456789012345678901234567890123456"}, 20, false)
	if !strings.Contains(got, "Cassocial\nhttps://social.examp\nle\nadm_123456789012345678901234567890123456\n") {
		t.Fatalf("small banner did not preserve wrapped URL and token lines: %q", got)
	}
	for _, line := range strings.Split(strings.TrimSuffix(got, "\n"), "\n")[:2] {
		if lipgloss.Width(line) > 20 {
			t.Errorf("small banner line width = %d, want <= 20: %q", lipgloss.Width(line), line)
		}
	}
}
