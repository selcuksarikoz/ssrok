package client

import (
	"strings"
	"testing"
	"time"
)

func TestParseSecurityEvent(t *testing.T) {
	now := time.Unix(1234, 0)
	tests := []struct {
		name     string
		msg      string
		wantType string
		wantSev  string
		wantIP   string
	}{
		{"auth failure", "\x1b[2m  ✨ AUTH 401 203.0.113.9\x1b[0m\n", "auth_failure", "warning", "203.0.113.9"},
		{"auth success", "  ✅ AUTH 200 198.51.100.2", "auth_success", "info", "198.51.100.2"},
		{"view", "  🔐 VIEW 200 198.51.100.3", "view", "info", "198.51.100.3"},
		{"rate limit", "⛔ Rate limit exceeded: 192.0.2.10", "rate_limit", "warning", "192.0.2.10"},
		{"blocked", "⛔ Blocked host 192.0.2.11", "blocked", "critical", "192.0.2.11"},
		{"osc prefix", "\x1b]52;c;evil\x07🔒 lock", "security_event", "warning", ""},
		{"empty", "", "security_event", "warning", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event := parseSecurityEvent(tt.msg, now)
			if event.EventType != tt.wantType {
				t.Fatalf("EventType = %q, want %q", event.EventType, tt.wantType)
			}
			if event.Severity != tt.wantSev {
				t.Fatalf("Severity = %q, want %q", event.Severity, tt.wantSev)
			}
			if event.IP != tt.wantIP {
				t.Fatalf("IP = %q, want %q", event.IP, tt.wantIP)
			}
			if event.ID == "" || !event.Timestamp.Equal(now) {
				t.Fatalf("missing id/timestamp: %+v", event)
			}
			if strings.ContainsAny(event.Details, "\x1b\x07\n\r") {
				t.Fatalf("Details contains control chars: %q", event.Details)
			}
		})
	}
}

func TestParseSecurityEventTruncatesDetails(t *testing.T) {
	msg := "⛔ " + strings.Repeat("a", maxSecurityDetailsLength+100)
	event := parseSecurityEvent(msg, time.Unix(1, 0))
	if stringWidth(event.Details) > maxSecurityDetailsLength {
		t.Fatalf("Details width = %d, want <= %d", stringWidth(event.Details), maxSecurityDetailsLength)
	}
}

func TestExtractSecurityIP(t *testing.T) {
	tests := []struct {
		fields []string
		want   string
	}{
		{[]string{"AUTH", "200", "192.0.2.1"}, "192.0.2.1"},
		{[]string{"AUTH", "200", "192.0.2.1:1234"}, "192.0.2.1"},
		{[]string{"VIEW", "200", "[2001:db8::1]"}, "2001:db8::1"},
		{[]string{"VIEW", "200", "not-an-ip"}, ""},
	}
	for _, tt := range tests {
		if got := extractSecurityIP(tt.fields); got != tt.want {
			t.Fatalf("extractSecurityIP(%v) = %q, want %q", tt.fields, got, tt.want)
		}
	}
}
