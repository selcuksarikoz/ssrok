package client

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	escByte   = 0x1b
	belByte   = 0x07
	delByte   = 0x7f
	maxWideLo = 0x1100
)

// sanitizeLine strips terminal escape/control sequences and truncates to maxWidth columns.
func sanitizeLine(s string, maxWidth int) string {
	if s == "" {
		return ""
	}

	var b strings.Builder
	width := 0
	for i := 0; i < len(s); {
		// Raw C1 control bytes.
		if s[i] >= 0x80 && s[i] <= 0x9f {
			c := s[i]
			i++
			i = skipRawControlSequence(s, i, c)
			continue
		}

		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			i++
			continue
		}

		if r == escByte {
			i += size
			if i >= len(s) {
				break
			}
			next, nsize := utf8.DecodeRuneInString(s[i:])
			i += nsize
			switch next {
			case '[':
				i = skipCSI(s, i)
			case ']', 'P', 'X', '^', '_':
				i = skipStringSequence(s, i)
			default:
				// Single-character escape sequence.
			}
			continue
		}

		// UTF-8 encoded C1 controls.
		if r >= 0x80 && r <= 0x9f {
			i += size
			switch r {
			case 0x9b:
				i = skipCSI(s, i)
			case 0x9d, 0x90, 0x98, 0x9e, 0x9f:
				i = skipStringSequence(s, i)
			}
			continue
		}

		if r < 0x20 || r == delByte {
			i += size
			continue
		}
		if r == '\u2028' || r == '\u2029' {
			r = ' '
		}

		w := runeDisplayWidth(r)
		if maxWidth > 0 && width+w > maxWidth {
			if width < maxWidth {
				b.WriteRune('…')
			}
			break
		}
		b.WriteRune(r)
		width += w
		i += size
	}
	return b.String()
}

func skipRawControlSequence(s string, i int, c byte) int {
	switch c {
	case 0x9b:
		return skipCSI(s, i)
	case 0x9d, 0x90, 0x98, 0x9e, 0x9f:
		return skipStringSequence(s, i)
	default:
		return i
	}
}

func skipCSI(s string, i int) int {
	for i < len(s) {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			i++
			continue
		}
		i += size
		if r >= 0x40 && r <= 0x7e {
			return i
		}
		if r == escByte {
			return i - size
		}
	}
	return i
}

func skipStringSequence(s string, i int) int {
	for i < len(s) {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			i++
			continue
		}
		switch r {
		case belByte, 0x9c:
			return i + size
		case escByte:
			j := i + size
			if j < len(s) && s[j] == '\\' {
				return j + 1
			}
			return i
		}
		i += size
	}
	return i
}

func runeDisplayWidth(r rune) int {
	if r == 0 {
		return 0
	}
	if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) || unicode.Is(unicode.Cf, r) {
		return 0
	}
	if isWideRune(r) {
		return 2
	}
	return 1
}

func isWideRune(r rune) bool {
	if r < maxWideLo {
		return false
	}
	return r <= 0x115f ||
		r == 0x2329 || r == 0x232a ||
		(r >= 0x2e80 && r <= 0xa4cf && r != 0x303f) ||
		(r >= 0xac00 && r <= 0xd7a3) ||
		(r >= 0xf900 && r <= 0xfaff) ||
		(r >= 0xfe10 && r <= 0xfe19) ||
		(r >= 0xfe30 && r <= 0xfe6f) ||
		(r >= 0xff00 && r <= 0xff60) ||
		(r >= 0xffe0 && r <= 0xffe6) ||
		(r >= 0x1f300 && r <= 0x1faff) ||
		(r >= 0x20000 && r <= 0x3fffd)
}

func stringWidth(s string) int {
	width := 0
	for _, r := range s {
		width += runeDisplayWidth(r)
	}
	return width
}
