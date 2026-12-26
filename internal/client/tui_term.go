package client

import (
	"io"
	"os"
)

const (
	defaultTerminalWidth  = 80
	defaultTerminalHeight = 24
)

func terminalCapabilities() (useANSI bool, useColor bool) {
	if !isTerminalFile(os.Stdout) {
		return false, false
	}
	term := os.Getenv("TERM")
	if term == "" || term == "dumb" {
		return false, false
	}
	if os.Getenv("NO_COLOR") != "" {
		return true, false
	}
	return true, true
}

func colorEnabled() bool {
	_, useColor := terminalCapabilities()
	return useColor
}

func terminalSize() (int, int) {
	w, h, ok := getTerminalSize(os.Stdout)
	if !ok || w <= 0 {
		w = defaultTerminalWidth
	}
	if !ok || h <= 0 {
		h = defaultTerminalHeight
	}
	return w, h
}

func terminalWidth() int {
	w, _ := terminalSize()
	return w
}

func style(color bool, code, text string) string {
	if !color || code == "" || text == "" {
		return text
	}
	return code + text + "\033[0m"
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func writePlainLine(w io.Writer, text string, maxWidth int) {
	_ = writeAll(w, []byte(sanitizeLine(text, maxWidth)+"\n"))
}
