package logging

import (
	"io"
	"log"
	"os"
	"sync"
)

// ConsoleMu serializes complete console lines and startup banners.
var ConsoleMu sync.Mutex

type consoleWriter struct{ output io.Writer }

func (writer consoleWriter) Write(data []byte) (int, error) {
	ConsoleMu.Lock()
	defer ConsoleMu.Unlock()
	return writer.output.Write(data)
}

// InstallStandardLogger routes standard log output through the shared console lock.
func InstallStandardLogger() {
	log.SetOutput(consoleWriter{output: os.Stderr})
}
