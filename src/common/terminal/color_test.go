package terminal

import "testing"

func TestColorEnabledForPrecedence(t *testing.T) {
	forceOn, forceOff := true, false
	configOn, configOff := true, false
	tests := []struct {
		name       string
		force      *bool
		configured *bool
		noColor    string
		term       string
		isTerminal bool
		want       bool
	}{
		{name: "NO_COLOR blocks forced on", force: &forceOn, noColor: "1", term: "xterm", isTerminal: true, want: false},
		{name: "forced on restores dumb terminal color", force: &forceOn, term: "dumb", isTerminal: true, want: true},
		{name: "forced on cannot color redirected output", force: &forceOn, term: "xterm", want: false},
		{name: "forced off overrides config", force: &forceOff, configured: &configOn, isTerminal: true, want: false},
		{name: "NO_COLOR blocks config", configured: &configOn, noColor: "1", term: "xterm", isTerminal: true, want: false},
		{name: "config cannot override dumb terminal", configured: &configOn, term: "dumb", isTerminal: true, want: false},
		{name: "config cannot color redirected output", configured: &configOn, term: "xterm", want: false},
		{name: "config disables color", configured: &configOff, isTerminal: true, want: false},
		{name: "NO_COLOR disables", noColor: "1", isTerminal: true, want: false},
		{name: "dumb terminal disables", term: "dumb", isTerminal: true, want: false},
		{name: "redirected output disables", term: "xterm", want: false},
		{name: "interactive terminal enables", term: "xterm", isTerminal: true, want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := ColorEnabledFor(test.force, test.configured, test.noColor, test.term, test.isTerminal)
			if got != test.want {
				t.Errorf("ColorEnabledFor() = %t, want %t", got, test.want)
			}
		})
	}
}
