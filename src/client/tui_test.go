package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func TestTUIMenuRespondsToResizeAndSelection(t *testing.T) {
	model := newTUIMenu("dark", true)
	if !strings.Contains(model.View(), "Loading Cassocial client") {
		t.Fatal("menu rendered before a terminal size was received")
	}
	updated, _ := model.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	model = updated.(tuiMenuModel)
	if view := model.View(); !strings.Contains(view, "Cassocial") || !strings.Contains(view, "navigate") {
		t.Fatalf("resized menu is missing its title or keyboard guidance: %q", view)
	}

	model.list.Select(1)
	updated, command := model.Update(tea.KeyMsg{Type: tea.KeyEnter})
	selected := updated.(tuiMenuModel)
	if selected.selected.command != "health" || command == nil {
		t.Fatalf("selection = %q with command %v, want health and quit", selected.selected.command, command)
	}
}

func TestTUIMenuInventoryMatchesCLICommandOrder(t *testing.T) {
	wantCommands := []string{
		"login",
		"health",
		"profile",
		"links",
		"shortlink create",
		"shortlink list",
		"shortlink delete",
	}
	model := newTUIMenu("dark", true)
	if len(model.list.Items()) != len(wantCommands) {
		t.Fatalf("TUI exposes %d actions, want %d", len(model.list.Items()), len(wantCommands))
	}
	help := captureClientStdout(t, printHelp)
	previousPosition := -1
	for index, expected := range wantCommands {
		item, ok := model.list.Items()[index].(tuiAction)
		if !ok {
			t.Fatalf("TUI item %d has type %T, want tuiAction", index, model.list.Items()[index])
		}
		if item.command != expected || item.title == "" || item.description == "" {
			t.Errorf("TUI item %d = %#v, want command %q with a screen title and description", index, item, expected)
		}
		helpCommand := expected
		if expected == "profile" || expected == "links" {
			helpCommand += " "
		}
		position := strings.Index(help, helpCommand)
		if position <= previousPosition {
			t.Errorf("CLI help does not list %q in TUI order", expected)
		}
		previousPosition = position
	}
}

func TestTUIMenuMinimalLayoutKeepsNavigationHelp(t *testing.T) {
	model := newTUIMenu("dark", false)
	updated, _ := model.Update(tea.WindowSizeMsg{Width: 48, Height: 12})
	model = updated.(tuiMenuModel)
	view := model.View()
	for _, instruction := range []string{"up/down move", "enter select", "? help", "q quit"} {
		if !strings.Contains(view, instruction) {
			t.Errorf("minimal TUI view is missing %q: %q", instruction, view)
		}
	}
}

func TestTUIMenuHeaderUsesTitleAndServerAtMinimalWidth(t *testing.T) {
	header := "cassocial-cli · 1.2.3\nServer: https://social.example"
	model := newTUIMenuWithHeader("dark", false, header)
	updated, _ := model.Update(tea.WindowSizeMsg{Width: 48, Height: 12})
	model = updated.(tuiMenuModel)
	view := model.View()
	for _, line := range []string{"cassocial-cli · 1.2.3", "Server: https://social.example"} {
		if !strings.Contains(view, line) {
			t.Errorf("minimal TUI header is missing %q: %q", line, view)
		}
	}
	if strings.Contains(view, "Cassocial client") {
		t.Fatalf("TUI added a project-specific header line: %q", view)
	}
}

func TestTUIMenuUsesASCIIHelpWhenUnicodeIsDisabled(t *testing.T) {
	model := newTUIMenu("dark", false)
	if got := model.list.KeyMap.CursorUp.Help().Key; got != "up/k" {
		t.Fatalf("ASCII cursor help key = %q, want up/k", got)
	}
	if got := model.list.KeyMap.NextPage.Help().Key; strings.ContainsAny(got, "←→") {
		t.Fatalf("ASCII page help contains Unicode arrows: %q", got)
	}

	model = newTUIMenu("dark", true)
	if got := model.list.KeyMap.CursorUp.Help().Key; got != "↑/k" {
		t.Fatalf("Unicode cursor help key = %q, want ↑/k", got)
	}
}

func TestTerminalPaletteForTheme(t *testing.T) {
	tests := []struct {
		name      string
		theme     string
		colorfgbg string
		want      string
	}{
		{name: "explicit light", theme: "light", colorfgbg: "15;0", want: "0"},
		{name: "explicit dark", theme: "dark", colorfgbg: "0;15", want: "15"},
		{name: "system light background", theme: "system", colorfgbg: "0;15", want: "0"},
		{name: "system dark background", theme: "system", colorfgbg: "15;0", want: "15"},
		{name: "unknown system background", theme: "system", colorfgbg: "", want: "15"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			palette := terminalPaletteForTheme(test.theme, test.colorfgbg)
			if palette.Foreground != test.want {
				t.Errorf("palette foreground = %q, want %q", palette.Foreground, test.want)
			}
		})
	}
}

func TestTUISetupVerifiesAndSavesServer(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/autodiscover" {
			t.Errorf("setup discovery path = %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"cassocial"}}`))
	}))
	defer server.Close()
	c := &client{configPath: filepath.Join(t.TempDir(), "cli.yml"), apiVersion: "v1", http: server.Client()}
	model := newTUISetup(c, "dark")
	probe := probeServerCommand(c, server.URL)().(setupProbeMsg)
	if probe.err != nil {
		t.Fatalf("probe server: %v", probe.err)
	}
	updated, _ := model.Update(probe)
	model = updated.(tuiSetupModel)
	if c.server != server.URL {
		t.Fatalf("configured server = %q, want %q", c.server, server.URL)
	}
	if !strings.Contains(model.status, "saved") {
		t.Fatalf("setup status = %q, want saved confirmation", model.status)
	}
	cfg, err := loadClientConfig(c.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Primary != server.URL {
		t.Fatalf("saved primary = %q, want %q", cfg.Server.Primary, server.URL)
	}
}

func TestTUISetupRejectsInvalidServerOrigin(t *testing.T) {
	model := newTUISetup(&client{}, "dark")
	model.input.SetValue("https://example.invalid/path")
	updated, command := model.Update(tea.KeyMsg{Type: tea.KeyEnter})
	model = updated.(tuiSetupModel)
	if command != nil || !strings.Contains(model.status, "without credentials, path") {
		t.Fatalf("invalid server result = %q, command %v", model.status, command)
	}
}

func TestTUISetupInitViewAndUpdateFailureStates(t *testing.T) {
	model := newTUISetup(&client{}, "dark")
	if model.Init() == nil {
		t.Fatal("setup Init returned no input blink command")
	}
	model.width = 80
	if view := model.View(); !strings.Contains(view, "Server URL") || !strings.Contains(view, "[Esc] Cancel") {
		t.Fatalf("setup view is missing its input guidance: %q", view)
	}
	updated, _ := model.Update(tea.WindowSizeMsg{Width: 20, Height: 10})
	model = updated.(tuiSetupModel)
	if model.input.Width != 12 {
		t.Fatalf("narrow terminal input width = %d, want minimum 12", model.input.Width)
	}
	updated, command := model.Update(setupProbeMsg{err: errors.New("unreachable")})
	model = updated.(tuiSetupModel)
	if command == nil || !strings.Contains(model.status, "Connection failed: unreachable") {
		t.Fatalf("probe failure state = %q with command %v", model.status, command)
	}
	updated, command = model.Update(tea.KeyMsg{Type: tea.KeyEsc})
	model = updated.(tuiSetupModel)
	if !model.cancelled || command == nil {
		t.Fatal("Escape did not cancel setup")
	}
}

func TestTUISetupReportsConfigSaveFailure(t *testing.T) {
	model := newTUISetup(&client{configPath: t.TempDir()}, "dark")
	updated, command := model.Update(setupProbeMsg{server: "https://example.invalid"})
	model = updated.(tuiSetupModel)
	if command == nil || !strings.Contains(model.status, "Could not save server configuration") {
		t.Fatalf("configuration save failure state = %q with command %v", model.status, command)
	}
}

func TestPromptTUIActionBuildsCommandArguments(t *testing.T) {
	var output strings.Builder
	command, arguments, err := promptTUIAction("shortlink create", strings.NewReader("profile-id\nhttps://example.test/path\ncustom\n"), &output)
	if err != nil {
		t.Fatalf("promptTUIAction: %v", err)
	}
	if command != "shortlink" || strings.Join(arguments, " ") != "create --profile profile-id --url https://example.test/path --code custom" {
		t.Fatalf("action = %q %#v", command, arguments)
	}
	if !strings.Contains(output.String(), "Destination URL:") {
		t.Errorf("prompts do not include the destination: %q", output.String())
	}
}
