package client

import (
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/skip2/go-qrcode"

	"ssrok/internal/constants"
	"ssrok/internal/tunnel"
	"ssrok/internal/utils"
)

const (
	tuiLabelWidth   = 12
	qrIndentColumns = 2
)

type tuiState struct {
	opts            TUIOptions
	ansi            bool
	color           bool
	width           int
	height          int
	publicURL       string
	magicURL        string
	dashboardURL    string
	durationDisplay string
	qrLines         []string
	qrWidth         int
	qrOK            bool
}

func newTUIState(opts TUIOptions, ansi, color bool, width, height int) *tuiState {
	if width <= 0 {
		width = defaultTerminalWidth
	}
	if height <= 0 {
		height = defaultTerminalHeight
	}
	state := &tuiState{
		opts:            opts,
		ansi:            ansi,
		color:           color,
		width:           width,
		height:          height,
		publicURL:       sanitizeLine(opts.PublicURL, 0),
		magicURL:        sanitizeLine(opts.MagicURL, 0),
		dashboardURL:    sanitizeLine(opts.DashboardDisplayURL, 0),
		durationDisplay: sanitizeLine(opts.DurationDisplay, 0),
	}
	state.qrLines, state.qrWidth, state.qrOK = buildQR(state.magicURL)
	return state
}

func (s *tuiState) resize(width, height int) {
	if width <= 0 {
		width = defaultTerminalWidth
	}
	if height <= 0 {
		height = defaultTerminalHeight
	}
	s.width = width
	s.height = height
}

func buildQR(content string) ([]string, int, bool) {
	if content == "" {
		return nil, 0, false
	}
	qr, err := qrcode.New(content, qrcode.Medium)
	if err != nil {
		return nil, 0, false
	}
	qr.DisableBorder = true
	raw := strings.TrimRight(qr.ToSmallString(false), "\r\n")
	if raw == "" {
		return nil, 0, false
	}
	lines := strings.Split(raw, "\n")
	width := 0
	for i, line := range lines {
		line = strings.TrimRight(line, "\r")
		lines[i] = line
		if w := stringWidth(line); w > width {
			width = w
		}
	}
	return lines, width, true
}

type tuiFrame struct {
	lines   []string
	qrLines []string
	showQR  bool
}

func buildFrame(s *tuiState, now time.Time, activeFromDash int64) tuiFrame {
	bytesIn, bytesOut, totalReqs, activeConns, blocked, rateLimited := tunnelCounters(s.opts.Tunnel)
	active := mergeActive(activeConns, activeFromDash)

	version := sanitizeLine(constants.Version, 32)
	header := "  " + style(s.color, constants.ColorBold+constants.ColorCyan, "ssrok") + " " +
		style(s.color, constants.ColorBold, "v"+version)
	subtitle := "  " + style(s.color, constants.ColorDim, "Secure Ephemeral Reverse Proxy")
	expiry := formatExpiry(s.opts.ExpiresAt, s.durationDisplay, now, s.ansi)

	lines := []string{
		header,
		subtitle,
		"",
		formatStatColumns([]string{
			"Recved: " + utils.FormatBytes(bytesIn),
			"Sent: " + utils.FormatBytes(bytesOut),
			"Req: " + strconv.FormatInt(totalReqs, 10),
		}, s.width, s.color),
		formatStatColumns([]string{
			"Active: " + strconv.FormatInt(active, 10),
			"Blocked: " + strconv.FormatInt(blocked, 10),
			"RateLimit: " + strconv.FormatInt(rateLimited, 10),
		}, s.width, s.color),
		"",
		formatField("magic url", s.magicURL, constants.ColorCyan, s.width, s.color),
		formatField("public url", s.publicURL, constants.ColorYellow, s.width, s.color),
		formatField("dashboard", s.dashboardURL, constants.ColorPurple, s.width, s.color),
		formatField("expires", expiry, "", s.width, s.color),
	}
	if !s.qrOK {
		lines = append(lines, "  "+style(s.color, constants.ColorDim, "QR unavailable"))
	}
	if s.height > 0 && len(lines) > s.height {
		lines = lines[:s.height]
	}

	showQR := s.ansi && s.qrOK && len(s.qrLines) > 0 &&
		len(lines)+1+len(s.qrLines) <= s.height &&
		s.width >= s.qrWidth+qrIndentColumns
	return tuiFrame{lines: lines, qrLines: s.qrLines, showQR: showQR}
}

func tunnelCounters(t *tunnel.Tunnel) (bytesIn, bytesOut, totalReqs, activeConns, blocked, rateLimited int64) {
	if t == nil {
		return
	}
	return atomic.LoadInt64(&t.BytesIn),
		atomic.LoadInt64(&t.BytesOut),
		atomic.LoadInt64(&t.TotalReqs),
		atomic.LoadInt64(&t.ActiveConns),
		atomic.LoadInt64(&t.Blocked),
		atomic.LoadInt64(&t.RateLimited)
}

func formatStatColumns(cols []string, width int, color bool) string {
	prefix := "  "
	available := width - len(prefix)
	if available < 1 {
		available = 1
	}
	colWidth := available / len(cols)
	if colWidth < 1 {
		colWidth = 1
	}

	var b strings.Builder
	b.WriteString(prefix)
	used := 0
	for i, col := range cols {
		remaining := available - used
		if remaining <= 0 {
			break
		}
		w := colWidth
		if i == len(cols)-1 || w > remaining {
			w = remaining
		}
		plain := sanitizeLine(col, w)
		if color {
			b.WriteString(constants.ColorBold)
			b.WriteString(plain)
			b.WriteString(constants.ColorReset)
		} else {
			b.WriteString(plain)
		}
		if pad := w - stringWidth(plain); pad > 0 {
			b.WriteString(strings.Repeat(" ", pad))
		}
		used += w
	}
	return strings.TrimRight(b.String(), " ")
}

func formatField(label, value, valueColor string, width int, color bool) string {
	prefix := "  "
	labelW := tuiLabelWidth
	available := width - len(prefix) - labelW - 1
	if available < 1 {
		labelW = 0
		available = width - len(prefix)
		if available < 1 {
			available = 1
		}
	}

	valueText := sanitizeLine(value, available)
	if labelW == 0 {
		if color && valueColor != "" {
			return prefix + valueColor + valueText + constants.ColorReset
		}
		return prefix + valueText
	}

	labelText := sanitizeLine(label, labelW)
	if pad := labelW - stringWidth(labelText); pad > 0 {
		labelText += strings.Repeat(" ", pad)
	}
	if color {
		labelPart := constants.ColorDim + labelText + constants.ColorReset
		valuePart := valueText
		if valueColor != "" {
			valuePart = valueColor + valueText + constants.ColorReset
		}
		return prefix + labelPart + " " + valuePart
	}
	return prefix + labelText + " " + valueText
}

func formatExpiry(expiresAt time.Time, durationDisplay string, now time.Time, showCountdown bool) string {
	if expiresAt.IsZero() {
		return durationDisplay
	}
	stamp := expiresAt.Format(constants.TimeFormatShort)
	remaining := expiresAt.Sub(now)
	if remaining <= 0 {
		return stamp + " (expired)"
	}
	if !showCountdown {
		if durationDisplay != "" {
			return stamp + " (" + durationDisplay + ")"
		}
		return stamp
	}
	return stamp + " (" + formatRemaining(remaining) + " left)"
}

func formatRemaining(d time.Duration) string {
	if d <= 0 {
		return "0s"
	}
	total := int64(d.Round(time.Second) / time.Second)
	if total < 1 {
		return "<1s"
	}
	hours := total / 3600
	minutes := (total % 3600) / 60
	seconds := total % 60
	switch {
	case hours > 0:
		return fmt.Sprintf("%dh%02dm%02ds", hours, minutes, seconds)
	case minutes > 0:
		return fmt.Sprintf("%dm%02ds", minutes, seconds)
	default:
		return fmt.Sprintf("%ds", seconds)
	}
}
