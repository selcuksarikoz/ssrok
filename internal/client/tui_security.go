package client

import (
	"net"
	"strings"
	"time"

	"github.com/google/uuid"

	"ssrok/internal/types"
)

const maxSecurityDetailsLength = 512

func parseSecurityEvent(msg string, now time.Time) types.SecurityEvent {
	clean := sanitizeLine(msg, maxSecurityDetailsLength)
	fields := strings.Fields(clean)
	lower := strings.ToLower(clean)

	eventType := "security_event"
	severity := "warning"

	switch {
	case strings.Contains(lower, "rate limit") || strings.Contains(lower, "rate_limit") || strings.Contains(lower, "ratelimit"):
		eventType = "rate_limit"
		severity = "warning"
	case strings.Contains(lower, "brute") || strings.Contains(lower, "blocked") || strings.Contains(lower, "⛔"):
		eventType = "blocked"
		severity = "critical"
	case len(fields) >= 3 && strings.EqualFold(fields[1], "AUTH"):
		eventType = "auth"
		severity = "warning"
		if fields[2] == "200" || strings.Contains(lower, "success") {
			eventType = "auth_success"
			severity = "info"
		} else if fields[2] == "401" || fields[2] == "403" || strings.Contains(lower, "fail") {
			eventType = "auth_failure"
			severity = "warning"
		}
	case len(fields) >= 3 && strings.EqualFold(fields[1], "VIEW"):
		eventType = "view"
		severity = "info"
	case strings.Contains(lower, "auth"):
		eventType = "auth"
		if strings.Contains(lower, "success") {
			severity = "info"
		}
	}

	return types.SecurityEvent{
		ID:        uuid.New().String(),
		EventType: eventType,
		IP:        extractSecurityIP(fields),
		Details:   clean,
		Severity:  severity,
		Timestamp: now,
	}
}

func extractSecurityIP(fields []string) string {
	for _, field := range fields {
		candidate := strings.Trim(field, "[](){}<>,;\"'")
		if ip := net.ParseIP(candidate); ip != nil {
			return ip.String()
		}
		if host, _, err := net.SplitHostPort(candidate); err == nil {
			if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
				return ip.String()
			}
		}
	}
	return ""
}
