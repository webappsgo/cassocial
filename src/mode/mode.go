package mode

import (
	"os"
	"strings"

	"github.com/webappsgo/cassocial/src/config"
)

// Mode represents the application mode
type Mode string

const (
	// Production mode - strict security, minimal logging, caching enabled
	Production Mode = "production"
	// Development mode - relaxed security, verbose logging, no caching
	Development Mode = "development"
	// Debug mode - explicit diagnostics mode with debug enabled by default
	Debug Mode = "debug"
)

// Current returns the current application mode
// Priority: MODE env var > default (production)
func Current() Mode {
	return FromString(os.Getenv("MODE"))
}

// IsProduction returns true if running in production mode
func IsProduction() bool {
	return Current() == Production
}

// IsDevelopment returns true if running in development mode
func IsDevelopment() bool {
	current := Current()
	return current == Development || current == Debug
}

// IsDebug returns true if debug mode is enabled.
// Priority: non-empty DEBUG env var > debug mode default > default (false).
func IsDebug() bool {
	if debugEnv, ok := os.LookupEnv("DEBUG"); ok && debugEnv != "" {
		return config.IsTruthy(debugEnv)
	}
	return Current() == Debug
}

// String returns the mode as a string
func (m Mode) String() string {
	return string(m)
}

// FromString converts a string to a Mode
func FromString(s string) Mode {
	s = strings.ToLower(strings.TrimSpace(s))

	switch s {
	case "development", "dev", "devel":
		return Development
	case "debug":
		return Debug
	case "production", "prod":
		return Production
	default:
		return Production
	}
}
