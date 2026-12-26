package client

import (
	"bufio"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"ssrok/internal/constants"
)

func TestReadLimitedLine(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		max       int
		want      string
		truncated bool
		wantErr   error
	}{
		{"newline", "hello\n", 10, "hello", false, nil},
		{"crlf", "hello\r\n", 10, "hello", false, nil},
		{"eof with data", "hello", 10, "hello", false, nil},
		{"empty eof", "", 10, "", false, io.EOF},
		{"truncated", "abcdef\n", 3, "abc", true, nil},
		{"empty line", "\n", 10, "", false, nil},
		{"default max", strings.Repeat("x", 20) + "\n", 0, strings.Repeat("x", 20), false, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, truncated, err := readLimitedLine(bufio.NewReader(strings.NewReader(tt.input)), tt.max)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if got != tt.want || truncated != tt.truncated {
				t.Fatalf("got (%q, %v), want (%q, %v)", got, truncated, tt.want, tt.truncated)
			}
		})
	}
}

func TestReadLimitedLineDiscardsOverflow(t *testing.T) {
	r := bufio.NewReader(strings.NewReader("abcdef\nnext\n"))
	got, truncated, err := readLimitedLine(r, 3)
	if err != nil || !truncated || got != "abc" {
		t.Fatalf("first read = (%q, %v, %v)", got, truncated, err)
	}
	next, truncated, err := readLimitedLine(r, 10)
	if err != nil || truncated || next != "next" {
		t.Fatalf("second read = (%q, %v, %v)", next, truncated, err)
	}
}

func TestParseRateLimitValue(t *testing.T) {
	tests := []struct {
		in      string
		want    int
		wantErr bool
	}{
		{"", constants.DefaultRateLimit, false},
		{"   ", constants.DefaultRateLimit, false},
		{"0", 0, false},
		{"15", 15, false},
		{" 42 ", 42, false},
		{"-1", 0, true},
		{"abc", 0, true},
		{"1.5", 0, true},
	}
	for _, tt := range tests {
		got, err := parseRateLimitValue(tt.in)
		if (err != nil) != tt.wantErr {
			t.Fatalf("parseRateLimitValue(%q) err = %v, wantErr %v", tt.in, err, tt.wantErr)
		}
		if !tt.wantErr && got != tt.want {
			t.Fatalf("parseRateLimitValue(%q) = %d, want %d", tt.in, got, tt.want)
		}
	}
}

func TestParseDurationMinutes(t *testing.T) {
	tests := []struct {
		in      string
		want    time.Duration
		clamped bool
		wantErr bool
	}{
		{"", constants.SessionDuration, false, false},
		{"60", 60 * time.Minute, false, false},
		{"1", constants.MinSessionDuration, true, false},
		{"1440", constants.MaxSessionDuration, false, false},
		{"9999", constants.MaxSessionDuration, true, false},
		{"0", 0, false, true},
		{"-5", 0, false, true},
		{"abc", 0, false, true},
	}
	for _, tt := range tests {
		got, clamped, err := parseDurationMinutes(tt.in)
		if (err != nil) != tt.wantErr {
			t.Fatalf("parseDurationMinutes(%q) err = %v, wantErr %v", tt.in, err, tt.wantErr)
		}
		if tt.wantErr {
			continue
		}
		if got != tt.want || clamped != tt.clamped {
			t.Fatalf("parseDurationMinutes(%q) = (%s, %v), want (%s, %v)", tt.in, got, clamped, tt.want, tt.clamped)
		}
	}
}
