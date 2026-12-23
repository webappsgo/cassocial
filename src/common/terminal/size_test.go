package terminal

import (
	"errors"
	"testing"
)

func TestSizeModeFor(t *testing.T) {
	tests := []struct {
		name string
		cols int
		rows int
		want SizeMode
	}{
		{"micro by columns", 39, 24, SizeModeMicro},
		{"micro by rows", 80, 9, SizeModeMicro},
		{"minimal", 40, 16, SizeModeMinimal},
		{"compact", 60, 24, SizeModeCompact},
		{"standard", 80, 24, SizeModeStandard},
		{"wide", 120, 40, SizeModeWide},
		{"ultrawide", 200, 60, SizeModeUltrawide},
		{"massive", 400, 80, SizeModeMassive},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := SizeModeFor(test.cols, test.rows); got != test.want {
				t.Errorf("SizeModeFor(%d, %d) = %v, want %v", test.cols, test.rows, got, test.want)
			}
		})
	}
}

func TestSizeModeCapabilities(t *testing.T) {
	if SizeModeMicro.ShowBorders() || SizeModeMinimal.ShowBorders() || !SizeModeCompact.ShowBorders() {
		t.Fatal("border visibility does not follow the responsive size breakpoints")
	}
	if SizeModeCompact.ShowSidebar() || !SizeModeWide.ShowSidebar() {
		t.Fatal("sidebar visibility does not follow the wide-screen breakpoint")
	}
}

func TestSetTerminalSizeAppliesFallbackAndRecomputesMode(t *testing.T) {
	setTerminalSize(0, 0, errors.New("terminal unavailable"))
	if got := GetTerminalSize(); got.Cols != 80 || got.Rows != 24 || got.Mode != SizeModeStandard {
		t.Fatalf("fallback terminal size = %#v, want 80x24 standard", got)
	}

	setTerminalSize(120, 40, nil)
	if got := GetTerminalSize(); got.Cols != 120 || got.Rows != 40 || got.Mode != SizeModeWide {
		t.Fatalf("updated terminal size = %#v, want 120x40 wide", got)
	}
}
