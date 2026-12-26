package client

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"time"
)

type tuiRenderer struct {
	out        io.Writer
	state      *tuiState
	entered    bool
	lastText   string
	lastLines  []string
	lastWidth  int
	lastHeight int
}

func newTUIRenderer(out io.Writer, state *tuiState) *tuiRenderer {
	return &tuiRenderer{out: out, state: state}
}

func (r *tuiRenderer) Enter() {
	if !r.state.ansi || r.entered {
		return
	}
	r.entered = true
	_ = writeAll(r.out, []byte("\033[?1049h\033[?25l\033[2J\033[H"))
}

func (r *tuiRenderer) Restore() {
	if !r.entered {
		return
	}
	r.entered = false
	_ = writeAll(r.out, []byte("\033[0m\033[2J\033[H\033[?25h\033[?1049l"))
}

func (r *tuiRenderer) Render(now time.Time, activeFromDash int64, forceFull bool) {
	frame := buildFrame(r.state, now, activeFromDash)
	text := strings.Join(frame.lines, "\n")

	var buf bytes.Buffer
	if !r.state.ansi {
		if !forceFull && text == r.lastText {
			return
		}
		buf.WriteString(text)
		buf.WriteByte('\n')
		r.lastText = text
		_ = writeAll(r.out, buf.Bytes())
		return
	}

	if forceFull || r.lastWidth != r.state.width || r.lastHeight != r.state.height {
		buf.WriteString("\033[0m\033[2J\033[H")
		row := 1
		for _, line := range frame.lines {
			fmt.Fprintf(&buf, "\033[%d;1H%s\033[K", row, line)
			row++
		}
		if frame.showQR {
			row++
			for _, qrLine := range frame.qrLines {
				fmt.Fprintf(&buf, "\033[%d;%dH%s\033[K", row, qrIndentColumns+1, qrLine)
				row++
			}
		}
		buf.WriteString("\033[J")
		r.lastText = text
		r.lastLines = append(r.lastLines[:0], frame.lines...)
		r.lastWidth = r.state.width
		r.lastHeight = r.state.height
		_ = writeAll(r.out, buf.Bytes())
		return
	}

	if text == r.lastText {
		return
	}
	if len(r.lastLines) != len(frame.lines) {
		for i, line := range frame.lines {
			fmt.Fprintf(&buf, "\033[%d;1H%s\033[K", i+1, line)
		}
	} else {
		for i, line := range frame.lines {
			if line == r.lastLines[i] {
				continue
			}
			fmt.Fprintf(&buf, "\033[%d;1H%s\033[K", i+1, line)
		}
	}
	r.lastText = text
	r.lastLines = append(r.lastLines[:0], frame.lines...)
	_ = writeAll(r.out, buf.Bytes())
}
