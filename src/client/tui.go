package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/list"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/webappsgo/cassocial/src/common/i18n"
	"github.com/webappsgo/cassocial/src/common/terminal"
	"github.com/webappsgo/cassocial/src/common/theme"
)

type tuiAction struct {
	title       string
	description string
	command     string
}

func (item tuiAction) FilterValue() string { return item.title + " " + item.description }

type tuiMenuModel struct {
	list     list.Model
	selected tuiAction
	width    int
	height   int
	sizeMode terminal.SizeMode
	unicode  bool
	styles   tuiStyles
	header   string
}

type tuiStyles struct {
	base     lipgloss.Style
	title    lipgloss.Style
	selected lipgloss.Style
	error    lipgloss.Style
	success  lipgloss.Style
	warning  lipgloss.Style
	muted    lipgloss.Style
	border   lipgloss.Style
}

func stylesFromTerminalPalette(palette theme.TerminalPalette) tuiStyles {
	return tuiStyles{
		base:     lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Foreground)),
		title:    lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Primary)).Bold(true),
		selected: lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Primary)).Bold(true),
		error:    lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Error)),
		success:  lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Success)),
		warning:  lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Warning)),
		muted:    lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Muted)),
		border:   lipgloss.NewStyle().BorderForeground(lipgloss.Color(palette.Border)),
	}
}

func terminalPaletteForTheme(name, colorfgbg string) theme.TerminalPalette {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "light":
		return theme.TerminalPaletteLight
	case "system", "auto":
		parts := strings.Split(colorfgbg, ";")
		if len(parts) > 1 {
			background, err := strconv.Atoi(parts[len(parts)-1])
			if err == nil && background >= 8 && background != 8 {
				return theme.TerminalPaletteLight
			}
		}
	}
	return theme.TerminalPaletteDark
}

func newTUIMenu(themeName string, unicode bool) tuiMenuModel {
	return newTUIMenuWithHeader(themeName, unicode, "Cassocial")
}

func newTUIMenuWithHeader(themeName string, unicode bool, header string) tuiMenuModel {
	palette := terminalPaletteForTheme(themeName, os.Getenv("COLORFGBG"))
	items := []list.Item{
		tuiAction{title: "Sign in", description: "Save a server account token", command: "login"},
		tuiAction{title: "Health", description: "Check the connected server", command: "health"},
		tuiAction{title: "Profile", description: "View a public profile", command: "profile"},
		tuiAction{title: "Profile links", description: "List links for a profile", command: "links"},
		tuiAction{title: "Create shortlink", description: "Create a shortlink for a profile", command: "shortlink create"},
		tuiAction{title: "List shortlinks", description: "List your shortlinks", command: "shortlink list"},
		tuiAction{title: "Delete shortlink", description: "Delete one of your shortlinks", command: "shortlink delete"},
	}
	styles := stylesFromTerminalPalette(palette)
	delegate := list.NewDefaultDelegate()
	delegate.Styles.NormalTitle = styles.base
	delegate.Styles.NormalDesc = styles.muted
	delegate.Styles.SelectedTitle = styles.selected
	delegate.Styles.SelectedDesc = lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Info))
	delegate.Styles.FilterMatch = styles.warning.Underline(true)
	menu := list.New(items, delegate, 80, 20)
	menu.SetShowTitle(false)
	menu.SetShowStatusBar(false)
	menu.SetShowHelp(true)
	menu.SetFilteringEnabled(true)
	menu.SetShowFilter(true)
	menu.DisableQuitKeybindings()
	if !unicode {
		menu.KeyMap.CursorUp.SetHelp("up/k", "up")
		menu.KeyMap.CursorDown.SetHelp("down/j", "down")
		menu.KeyMap.PrevPage.SetHelp("left/h", "prev page")
		menu.KeyMap.NextPage.SetHelp("right/l", "next page")
		menu.Paginator.ActiveDot = ">"
		menu.Paginator.InactiveDot = "."
	}
	return tuiMenuModel{list: menu, unicode: unicode, styles: styles, header: header}
}

func (model tuiMenuModel) Init() tea.Cmd { return nil }

func (model tuiMenuModel) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch value := message.(type) {
	case tea.WindowSizeMsg:
		model.width = value.Width
		model.height = value.Height
		model.sizeMode = terminal.SizeModeFor(value.Width, value.Height)
		model.list.SetShowTitle(false)
		model.list.SetShowHelp(model.sizeMode >= terminal.SizeModeMinimal)
		width, height := value.Width-2, value.Height-3
		if width < 20 {
			width = value.Width
		}
		if height < 5 {
			height = value.Height
		}
		model.list.SetSize(width, height)
		return model, nil
	case tea.KeyMsg:
		if value.Type == tea.KeyCtrlC || (value.String() == "q" && model.list.FilterState() != list.Filtering) {
			return model, tea.Quit
		}
		if value.Type == tea.KeyEnter {
			if item, ok := model.list.SelectedItem().(tuiAction); ok {
				model.selected = item
				return model, tea.Quit
			}
		}
	}
	updated, command := model.list.Update(message)
	model.list = updated
	return model, command
}

func (model tuiMenuModel) View() string {
	if model.width < 1 {
		return "Loading Cassocial client..."
	}
	content := model.header + "\n" + model.list.View()
	if model.sizeMode <= terminal.SizeModeMicro {
		return lipgloss.NewStyle().Width(model.width).Render(content)
	}
	help := "up/down navigate  enter select  / search  ? help  q quit"
	if model.unicode {
		help = "↑/↓ navigate  enter select  / search  ? help  q quit"
	}
	if model.sizeMode <= terminal.SizeModeMinimal {
		help = "up/down move  enter select  ? help  q quit"
	}
	footer := model.styles.muted.Render(help)
	return lipgloss.NewStyle().Width(model.width).Render(content + "\n" + footer)
}

type tuiSetupModel struct {
	client    *client
	input     textinput.Model
	styles    tuiStyles
	width     int
	status    string
	resultErr error
	cancelled bool
}

type setupProbeMsg struct {
	server string
	err    error
}

func newTUISetup(client *client, themeName string) tuiSetupModel {
	palette := terminalPaletteForTheme(themeName, os.Getenv("COLORFGBG"))
	input := textinput.New()
	input.Placeholder = "https://your-server.example.com"
	input.Prompt = "> "
	input.CharLimit = 2048
	input.Focus()
	return tuiSetupModel{
		client: client,
		input:  input,
		styles: stylesFromTerminalPalette(palette),
		status: "No server is configured. Enter a server URL and test the connection.",
	}
}

func (model tuiSetupModel) Init() tea.Cmd { return textinput.Blink }

func (model tuiSetupModel) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch value := message.(type) {
	case tea.WindowSizeMsg:
		model.width = value.Width
		model.input.Width = value.Width - 14
		if model.input.Width < 12 {
			model.input.Width = 12
		}
		if model.input.Width > 100 {
			model.input.Width = 100
		}
		return model, nil
	case setupProbeMsg:
		if value.err != nil {
			model.status = "Connection failed: " + value.err.Error()
			model.input.Focus()
			return model, textinput.Blink
		}
		if err := saveClientServerConfig(model.client.configPath, value.server, model.client.cluster); err != nil {
			model.status = "Could not save server configuration: " + err.Error()
			model.input.Focus()
			return model, textinput.Blink
		}
		model.client.server = strings.TrimRight(value.server, "/")
		model.status = "Connection verified and server configuration saved."
		return model, tea.Quit
	case tea.KeyMsg:
		switch value.Type {
		case tea.KeyCtrlC, tea.KeyEsc:
			model.cancelled = true
			return model, tea.Quit
		case tea.KeyEnter:
			server := strings.TrimSpace(model.input.Value())
			if !validServerURL(server) {
				model.status = "Enter an http or https server origin without credentials, path, query, or fragment."
				return model, nil
			}
			model.status = "Testing the connection..."
			return model, probeServerCommand(model.client, server)
		}
	}
	updated, command := model.input.Update(message)
	model.input = updated
	return model, command
}

func (model tuiSetupModel) View() string {
	if model.width < 1 {
		return "Loading Cassocial setup..."
	}
	content := model.styles.title.Render("Cassocial setup") + "\n\n" + model.status + "\n\nServer URL:\n" + model.input.View() + "\n\n[Enter] Test connection    [Esc] Cancel"
	return lipgloss.NewStyle().Width(model.width).Render(content)
}

func probeServerCommand(client *client, server string) tea.Cmd {
	return func() tea.Msg {
		err := verifyServerCandidate(server, client.http)
		return setupProbeMsg{server: server, err: err}
	}
}

func runClientSetupWizard(client *client, themeName string, input io.Reader, output io.Writer) error {
	program := tea.NewProgram(newTUISetup(client, themeName), tea.WithAltScreen(), tea.WithInput(input), tea.WithOutput(output))
	final, err := program.Run()
	if err != nil {
		return fmt.Errorf("run client setup: %w", err)
	}
	model, ok := final.(tuiSetupModel)
	if !ok {
		return fmt.Errorf("client setup returned an unexpected result")
	}
	if model.cancelled {
		return &cliExitError{code: 78, err: fmt.Errorf("setup cancelled")}
	}
	return model.resultErr
}

func runClientTUI(client *client, themeName string, mouse, unicode bool, input io.Reader, output io.Writer) error {
	if client.server == "" {
		if err := runClientSetupWizard(client, themeName, input, output); err != nil {
			return err
		}
	}
	header := clientTUITitle(client)
	options := []tea.ProgramOption{tea.WithAltScreen(), tea.WithInput(input), tea.WithOutput(output)}
	if mouse {
		options = append(options, tea.WithMouseCellMotion())
	}
	program := tea.NewProgram(newTUIMenuWithHeader(themeName, unicode, header), options...)
	final, err := program.Run()
	if err != nil {
		return fmt.Errorf("run client TUI: %w", err)
	}
	model, ok := final.(tuiMenuModel)
	if !ok || model.selected.command == "" {
		return nil
	}
	command, arguments, err := promptTUIAction(model.selected.command, bufio.NewReader(input), output)
	if err != nil {
		return err
	}
	return client.run(command, arguments)
}

func clientTUITitle(client *client) string {
	binaryName := filepath.Base(os.Args[0])
	if binaryName == "." || binaryName == "" {
		binaryName = "cassocial-cli"
	}
	title := binaryName + " · " + Version
	if client != nil && strings.TrimSpace(client.server) != "" {
		label := i18n.Translate(client.lang, "cli.banner_server_label")
		title += "\n" + label + ": " + strings.TrimSpace(client.server)
	}
	return title
}

func promptTUIAction(action string, input io.Reader, output io.Writer) (string, []string, error) {
	if _, ok := input.(*bufio.Reader); !ok {
		input = bufio.NewReader(input)
	}
	switch action {
	case "health", "login":
		return action, nil, nil
	case "profile":
		slug, err := promptTUIValue(input, output, "Profile slug: ")
		return "profile", []string{slug}, err
	case "links":
		profileID, err := promptTUIValue(input, output, "Profile ID: ")
		return "links", []string{profileID}, err
	case "shortlink list":
		return "shortlink", []string{"list"}, nil
	case "shortlink create":
		profileID, err := promptTUIValue(input, output, "Profile ID: ")
		if err != nil {
			return "", nil, err
		}
		target, err := promptTUIValue(input, output, "Destination URL: ")
		if err != nil {
			return "", nil, err
		}
		code, err := promptTUIValue(input, output, "Custom code (optional): ")
		arguments := []string{"create", "--profile", profileID, "--url", target}
		if code != "" {
			arguments = append(arguments, "--code", code)
		}
		return "shortlink", arguments, err
	case "shortlink delete":
		code, err := promptTUIValue(input, output, "Shortlink code: ")
		return "shortlink", []string{"delete", "--code", code}, err
	default:
		return "", nil, fmt.Errorf("unknown TUI action %q", action)
	}
}

func promptTUIValue(input io.Reader, output io.Writer, prompt string) (string, error) {
	if _, err := fmt.Fprint(output, prompt); err != nil {
		return "", err
	}
	reader, ok := input.(*bufio.Reader)
	if !ok {
		reader = bufio.NewReader(input)
	}
	value, err := reader.ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	value = strings.TrimSpace(value)
	if value == "" && err == io.EOF {
		return "", fmt.Errorf("input ended before a value was entered")
	}
	return value, nil
}

func runDefaultTUI(client *client, themeName string, mouse, unicode bool) error {
	return runClientTUI(client, themeName, mouse, unicode, os.Stdin, os.Stdout)
}
