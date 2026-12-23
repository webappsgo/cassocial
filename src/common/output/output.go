package output

import (
	"os"
	"sync"

	"github.com/webappsgo/cassocial/src/common/terminal"
	"golang.org/x/term"
)

var settings struct {
	sync.RWMutex
	color *bool
	emoji *bool
	force *bool
}

// Configure installs the per-binary color and emoji preferences.
func Configure(color, emoji, force *bool) {
	settings.Lock()
	settings.color = copyBool(color)
	settings.emoji = copyBool(emoji)
	settings.force = copyBool(force)
	settings.Unlock()
}

// ColorEnabled reports whether ANSI color is allowed for stdout.
func ColorEnabled() bool {
	settings.RLock()
	configured := copyBool(settings.color)
	force := copyBool(settings.force)
	settings.RUnlock()
	return terminal.ColorEnabled(force, configured)
}

// EmojiEnabled reports whether decorative Unicode icons are allowed.
func EmojiEnabled() bool {
	if !term.IsTerminal(int(os.Stdout.Fd())) || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	settings.RLock()
	emoji := copyBool(settings.emoji)
	settings.RUnlock()
	return emoji == nil || *emoji
}

func copyBool(value *bool) *bool {
	if value == nil {
		return nil
	}
	copyValue := *value
	return &copyValue
}
