package banner

import (
	"os"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/webappsgo/cassocial/src/common/logging"
	"github.com/webappsgo/cassocial/src/common/output"
	"github.com/webappsgo/cassocial/src/common/terminal"
	"golang.org/x/term"
)

// Line is one banner line, with a plain and optional decorated form.
type Line struct {
	Icon  string
	Plain string
	Fancy string
}

func (line Line) fancy() string {
	if line.Fancy != "" {
		return line.Fancy
	}
	if line.Icon != "" {
		return line.Icon + " " + line.Plain
	}
	return line.Plain
}

// Banner groups related lines for x-large box dividers.
type Banner struct {
	Groups     [][]Line
	Micro      string
	MicroToken string
	After      []string
}

// Render returns the banner in the layout selected by the current console.
func Render(b Banner) string {
	fd := int(os.Stdout.Fd())
	size := terminal.GetTerminalSize()
	plain := !term.IsTerminal(fd) || !output.EmojiEnabled() || os.Getenv("TERM") == "dumb" || os.Getenv("NO_COLOR") != ""
	return renderAt(b, size.Cols, plain)
}

func renderAt(b Banner, width int, plain bool) string {
	var out strings.Builder
	writeLines := func(fancy bool) {
		for _, group := range b.Groups {
			for _, line := range group {
				if fancy {
					out.WriteString(line.fancy())
				} else {
					out.WriteString(line.Plain)
				}
				out.WriteByte('\n')
			}
		}
	}
	switch {
	case plain:
		writeLines(false)
	case width < 40:
		writeSmall(&out, b.Micro, b.MicroToken, width)
	case width < 60:
		writeLines(false)
	case width < 80:
		writeLines(true)
	default:
		if box, ok := renderBox(b.Groups, width); ok {
			out.WriteString(box)
		} else {
			writeLines(true)
		}
	}
	for _, line := range b.After {
		out.WriteString(line + "\n")
	}
	result := out.String()
	if output.ColorEnabled() {
		return "\x1b[36m" + result + "\x1b[0m"
	}
	return result
}

func writeSmall(out *strings.Builder, micro, token string, width int) {
	if width < 1 {
		width = 1
	}
	if lipgloss.Width(micro) <= width {
		out.WriteString(micro + "\n")
	} else if split := strings.LastIndex(micro, " "); split > 0 {
		out.WriteString(micro[:split] + "\n")
		writeWrapped(out, micro[split+1:], width)
	} else {
		writeWrapped(out, micro, width)
	}
	if token != "" {
		out.WriteString(token + "\n")
	}
}

func writeWrapped(out *strings.Builder, value string, width int) {
	var line strings.Builder
	lineWidth := 0
	for _, character := range value {
		part := string(character)
		partWidth := lipgloss.Width(part)
		if lineWidth > 0 && lineWidth+partWidth > width {
			out.WriteString(line.String() + "\n")
			line.Reset()
			lineWidth = 0
		}
		line.WriteString(part)
		lineWidth += partWidth
	}
	if line.Len() > 0 {
		out.WriteString(line.String() + "\n")
	}
}

func renderBox(groups [][]Line, width int) (string, bool) {
	inner := 0
	for _, group := range groups {
		for _, line := range group {
			inner = max(inner, lipgloss.Width(line.fancy()))
		}
	}
	if inner+6 > width {
		return "", false
	}
	bar := strings.Repeat("─", inner+4)
	var out strings.Builder
	out.WriteString("╭" + bar + "╮\n")
	for _, group := range groups {
		for _, line := range group {
			fancy := line.fancy()
			out.WriteString("│  " + fancy + strings.Repeat(" ", inner-lipgloss.Width(fancy)) + "  │\n")
		}
	}
	out.WriteString("╰" + bar + "╯\n")
	return out.String(), true
}

// Print writes the complete banner under the console lock shared with logging.
func Print(b Banner) {
	logging.ConsoleMu.Lock()
	defer logging.ConsoleMu.Unlock()
	_, _ = os.Stdout.WriteString(Render(b))
}
