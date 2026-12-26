package client

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"ssrok/internal/constants"
	"ssrok/internal/tunnel"
)

func TestBuildQR(t *testing.T) {
	lines, width, ok := buildQR("https://example.com/abc?token=def")
	if !ok || len(lines) == 0 || width <= 0 {
		t.Fatalf("buildQR failed: ok=%v lines=%d width=%d", ok, len(lines), width)
	}
	for _, line := range lines {
		if stringWidth(line) > width {
			t.Fatalf("qr line wider than measured width")
		}
	}

	if _, _, ok := buildQR(""); ok {
		t.Fatal("empty QR content should fail")
	}
	if _, _, ok := buildQR(strings.Repeat("a", 10000)); ok {
		t.Fatal("oversized QR content should fail gracefully")
	}
}

func TestFormatRemaining(t *testing.T) {
	tests := []struct {
		d    time.Duration
		want string
	}{
		{0, "0s"},
		{-time.Second, "0s"},
		{200 * time.Millisecond, "<1s"},
		{30 * time.Second, "30s"},
		{90 * time.Second, "1m30s"},
		{3661 * time.Second, "1h01m01s"},
		{2 * time.Hour, "2h00m00s"},
	}
	for _, tt := range tests {
		if got := formatRemaining(tt.d); got != tt.want {
			t.Fatalf("formatRemaining(%s) = %q, want %q", tt.d, got, tt.want)
		}
	}
}

func TestFormatExpiry(t *testing.T) {
	now := time.Date(2026, 1, 2, 15, 4, 5, 0, time.UTC)
	expires := now.Add(90 * time.Second)

	got := formatExpiry(expires, "1 hour", now, true)
	wantStamp := expires.Format(constants.TimeFormatShort)
	if !strings.Contains(got, "1m30s left") || !strings.Contains(got, wantStamp) {
		t.Fatalf("countdown expiry = %q, want stamp %q", got, wantStamp)
	}
	got = formatExpiry(expires, "1 hour", now, false)
	if !strings.Contains(got, "1 hour") {
		t.Fatalf("plain expiry = %q", got)
	}
	if got := formatExpiry(now, "1 hour", now, true); !strings.Contains(got, "expired") {
		t.Fatalf("expired = %q", got)
	}
	if got := formatExpiry(time.Time{}, "1 hour", now, true); got != "1 hour" {
		t.Fatalf("zero expiry = %q", got)
	}
}

func TestRendererAlternateScreenLifecycle(t *testing.T) {
	var buf bytes.Buffer
	opts := TUIOptions{MagicURL: "https://example.com/x?token=abc", PublicURL: "https://example.com/x", DurationDisplay: "1 hour"}
	state := newTUIState(opts, true, false, 100, 60)
	r := newTUIRenderer(&buf, state)

	r.Enter()
	enterOut := buf.String()
	if !strings.Contains(enterOut, "\033[?1049h") || !strings.Contains(enterOut, "\033[?25l") {
		t.Fatalf("Enter output missing alternate screen/cursor hide: %q", enterOut)
	}

	buf.Reset()
	r.Restore()
	restoreOut := buf.String()
	for _, want := range []string{"\033[?25h", "\033[?1049l", "\033[2J"} {
		if !strings.Contains(restoreOut, want) {
			t.Fatalf("Restore output missing %q: %q", want, restoreOut)
		}
	}

	buf.Reset()
	r.Restore()
	if buf.Len() != 0 {
		t.Fatalf("second Restore should be idempotent, got %q", buf.String())
	}
}

func TestRendererPartialUpdateKeepsQR(t *testing.T) {
	var buf bytes.Buffer
	tun := &tunnel.Tunnel{BytesIn: 100}
	now := time.Unix(1000, 0)
	opts := TUIOptions{
		Tunnel:          tun,
		MagicURL:        "https://example.com/x?token=abc",
		PublicURL:       "https://example.com/x",
		DurationDisplay: "1 hour",
	}
	state := newTUIState(opts, true, false, 100, 60)
	r := newTUIRenderer(&buf, state)

	r.Render(now, 0, true)
	initial := buf.String()
	if !strings.ContainsAny(initial, "█▀▄") {
		t.Fatalf("initial full frame should contain QR blocks")
	}

	buf.Reset()
	r.Render(now, 0, false)
	if buf.Len() != 0 {
		t.Fatalf("unchanged frame should not redraw, got %q", buf.String())
	}

	tun.BytesIn = 2048
	buf.Reset()
	r.Render(now, 0, false)
	updated := buf.String()
	if !strings.Contains(updated, "2.00 KB") {
		t.Fatalf("partial update missing new stats: %q", updated)
	}
	if strings.ContainsAny(updated, "█▀▄") {
		t.Fatalf("partial update should not redraw QR: %q", updated)
	}
}

func TestRendererPlainModeHasNoANSI(t *testing.T) {
	var buf bytes.Buffer
	opts := TUIOptions{
		MagicURL:        "https://example.com/x?token=\x1b[31mabc",
		PublicURL:       "https://example.com/x",
		DurationDisplay: "1 hour",
	}
	state := newTUIState(opts, false, false, 80, 24)
	r := newTUIRenderer(&buf, state)
	now := time.Unix(1000, 0)
	r.Render(now, 0, true)
	out := buf.String()
	if strings.Contains(out, "\033") {
		t.Fatalf("plain mode output contains ANSI: %q", out)
	}
	if strings.Contains(out, "█") {
		t.Fatalf("plain mode should not render QR: %q", out)
	}
	if !strings.Contains(out, "https://example.com/x?token=abc") {
		t.Fatalf("plain mode missing sanitized URL: %q", out)
	}
}

func TestWidthAwareFormatting(t *testing.T) {
	long := strings.Repeat("x", 200)
	for _, width := range []int{10, 20, 40, 80} {
		line := formatField("magic url", long, "", width, false)
		if stringWidth(line) > width {
			t.Fatalf("field width %d produced width %d: %q", width, stringWidth(line), line)
		}
		stats := formatStatColumns([]string{"Recved: " + long, "Sent: " + long, "Req: 123"}, width, false)
		if stringWidth(stats) > width {
			t.Fatalf("stats width %d produced width %d: %q", width, stringWidth(stats), stats)
		}
	}
}

func TestBuildFrameSmallTerminalAndBadQR(t *testing.T) {
	opts := TUIOptions{
		MagicURL:        strings.Repeat("a", 10000),
		PublicURL:       "https://example.com/x",
		DurationDisplay: "1 hour",
	}
	state := newTUIState(opts, true, false, 10, 4)
	frame := buildFrame(state, time.Unix(1, 0), 0)
	if len(frame.lines) > 4 {
		t.Fatalf("frame exceeded terminal height: %d", len(frame.lines))
	}
	if frame.showQR {
		t.Fatal("QR should not be shown in tiny terminal")
	}
}
