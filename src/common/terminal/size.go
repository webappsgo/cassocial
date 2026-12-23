package terminal

import (
	"os"
	"sync"

	"golang.org/x/term"
)

var (
	sizeOnce sync.Once
	sizeMu   sync.RWMutex
	current  TerminalSize
)

type SizeMode int

const (
	SizeModeMicro SizeMode = iota
	SizeModeMinimal
	SizeModeCompact
	SizeModeStandard
	SizeModeWide
	SizeModeUltrawide
	SizeModeMassive
)

type TerminalSize struct {
	Cols int
	Rows int
	Mode SizeMode
}

func GetTerminalSize() TerminalSize {
	sizeOnce.Do(func() {
		updateTerminalSize()
		go watchTerminalSize()
	})
	sizeMu.RLock()
	defer sizeMu.RUnlock()
	return current
}

func updateTerminalSize() {
	cols, rows, err := term.GetSize(int(os.Stdout.Fd()))
	setTerminalSize(cols, rows, err)
}

func setTerminalSize(cols, rows int, err error) {
	if err != nil || cols <= 0 {
		cols = 80
	}
	if err != nil || rows <= 0 {
		rows = 24
	}
	sizeMu.Lock()
	current = TerminalSize{Cols: cols, Rows: rows, Mode: SizeModeFor(cols, rows)}
	sizeMu.Unlock()
}

func SizeModeFor(cols, rows int) SizeMode {
	switch {
	case cols < 40 || rows < 10:
		return SizeModeMicro
	case cols < 60 || rows < 16:
		return SizeModeMinimal
	case cols < 80 || rows < 24:
		return SizeModeCompact
	case cols < 120 || rows < 40:
		return SizeModeStandard
	case cols < 200 || rows < 60:
		return SizeModeWide
	case cols < 400 || rows < 80:
		return SizeModeUltrawide
	default:
		return SizeModeMassive
	}
}

func (mode SizeMode) ShowASCIIArt() bool { return mode >= SizeModeStandard }
func (mode SizeMode) ShowBorders() bool  { return mode >= SizeModeCompact }
func (mode SizeMode) ShowSidebar() bool  { return mode >= SizeModeWide }
func (mode SizeMode) ShowIcons() bool    { return mode >= SizeModeMinimal }
