package client

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSanitizeLineStripsTerminalSequences(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"plain", "hello world", "hello world"},
		{"csi color", "\x1b[31mred\x1b[0m", "red"},
		{"csi clear", "\x1b[2J\x1b[Hok", "ok"},
		{"osc bel", "\x1b]52;c;SGVsbG8=\x07visible", "visible"},
		{"osc st", "\x1b]0;title\x1b\\hello", "hello"},
		{"dcs", "\x1bPqdata\x1b\\after", "after"},
		{"c0 controls", "a\x00b\tc\nd\re", "abcde"},
		{"del", "\x7fok", "ok"},
		{"utf8 c1 csi", "\u009b31mhidden\u009b0mok", "hiddenok"},
		{"raw c1 csi", "\x9b31mhidden", "hidden"},
		{"utf8 c1 control", "safe\u0085text", "safetext"},
		{"unterminated osc", "\x1b]52;c;abc", ""},
		{"unterminated csi", "\x1b[31", ""},
		{"invalid utf8", "a\xffb", "ab"},
		{"line separator", "a\u2028b\u2029c", "a b c"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := sanitizeLine(tt.in, 0); got != tt.want {
				t.Fatalf("sanitizeLine(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestSanitizeLineNoControlRunesRemain(t *testing.T) {
	in := "\x1b]52;c;dG9rZW4=\x07https://evil\x1b[31m\n\r\x00\x9b2J\u009d0;title\u009c"
	got := sanitizeLine(in, 0)
	for _, r := range got {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == utf8.RuneError {
			t.Fatalf("sanitized output contains control rune %U in %q", r, got)
		}
	}
	if strings.Contains(got, "\x1b") || strings.Contains(got, "dG9rZW4=") {
		t.Fatalf("escape or osc payload survived: %q", got)
	}
}

func TestSanitizeLineTruncatesToWidth(t *testing.T) {
	longURL := "https://example.com/" + strings.Repeat("a", 200)
	for _, max := range []int{1, 5, 20, 80} {
		got := sanitizeLine(longURL, max)
		if w := stringWidth(got); w > max {
			t.Fatalf("max=%d width=%d got=%q", max, w, got)
		}
	}

	got := sanitizeLine(strings.Repeat("界", 10), 5)
	if w := stringWidth(got); w > 5 {
		t.Fatalf("wide truncation width=%d got=%q", w, got)
	}
	if got != "界界…" {
		t.Fatalf("wide truncation got %q, want %q", got, "界界…")
	}

	if got := sanitizeLine("abc", 0); got != "abc" {
		t.Fatalf("unlimited sanitize changed input: %q", got)
	}
}

func TestSanitizeLineLongTokenWithEscapes(t *testing.T) {
	token := strings.Repeat("t", 128) + "\x1b[2J\x1b]0;x\x07"
	got := sanitizeLine(token, 64)
	if stringWidth(got) > 64 {
		t.Fatalf("width exceeded: %d", stringWidth(got))
	}
	if strings.ContainsAny(got, "\x1b\x07") {
		t.Fatalf("control chars remain: %q", got)
	}
}

func TestRuneDisplayWidth(t *testing.T) {
	if runeDisplayWidth('a') != 1 || runeDisplayWidth('界') != 2 || runeDisplayWidth(0x0301) != 0 {
		t.Fatalf("unexpected rune widths")
	}
}
