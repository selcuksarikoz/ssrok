package logger

import (
	"os"
	"strings"
	"testing"

	"ssrok/internal/types"
)

func TestRedactSecrets(t *testing.T) {
	cases := []struct {
		name   string
		input  string
		secret string
	}{
		{"query token", "wss://example.com/ws/id?token=secret123&x=1", "secret123"},
		{"encoded token", "https://example.com/path?a=1&access_token=abc%2Fdef", "abc%2Fdef"},
		{"form body", "username=alice&password=hunter2&x=1", "hunter2"},
		{"json token", `{"token":"json-secret","other":1}`, "json-secret"},
		{"authorization header", "Authorization: Bearer bearer-secret\n", "bearer-secret"},
		{"cookie header", "Cookie: session=cookie-secret", "cookie-secret"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RedactSecrets(tc.input)
			if strings.Contains(got, tc.secret) {
				t.Fatalf("RedactSecrets(%q) leaked secret: %q", tc.input, got)
			}
			if !strings.Contains(got, "[REDACTED]") {
				t.Fatalf("RedactSecrets(%q) = %q, expected redaction marker", tc.input, got)
			}
		})
	}

	if got := RedactSecrets(""); got != "" {
		t.Fatalf("RedactSecrets empty = %q", got)
	}
	if got := RedactSecrets("normal log message"); got != "normal log message" {
		t.Fatalf("RedactSecrets modified non-sensitive message: %q", got)
	}
}

func TestLoggerPermissionsAndRedaction(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	logDir, err := getLogDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(logDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(logDir, 0755); err != nil {
		t.Fatal(err)
	}
	logFile := logDir + string(os.PathSeparator) + "session.log"
	if err := os.WriteFile(logFile, nil, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(logFile, 0644); err != nil {
		t.Fatal(err)
	}

	log, err := NewLogger("session")
	if err != nil {
		t.Fatalf("NewLogger() error = %v", err)
	}

	dirInfo, err := os.Stat(log.GetLogDir())
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0700 {
		t.Errorf("log dir perm = %o, want 0700", dirInfo.Mode().Perm())
	}
	fileInfo, err := os.Stat(log.GetLogPath())
	if err != nil {
		t.Fatal(err)
	}
	if fileInfo.Mode().Perm() != 0600 {
		t.Errorf("log file perm = %o, want 0600", fileInfo.Mode().Perm())
	}

	headers := map[string][]string{"Authorization": {"Bearer header-secret"}}
	log.LogEvent("Connecting to wss://example.com/ws/id?token=event-secret&x=1", 80)
	log.Log(types.HTTPLog{
		Method: "GET",
		Path:   "/api?token=path-secret&foo=bar",
		Request: types.RequestDetails{
			Headers:     headers,
			QueryParams: map[string][]string{"token": {"query-secret"}},
			Body:        `{"password":"body-secret"}`,
		},
		Response: types.ResponseDetails{
			Headers: map[string][]string{"Set-Cookie": {"session=response-secret"}},
			Body:    "token=response-body-secret",
		},
	})
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}

	if headers["Authorization"][0] != "Bearer header-secret" {
		t.Fatal("logger mutated caller header map")
	}

	data, err := os.ReadFile(log.GetLogPath())
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	for _, secret := range []string{
		"event-secret", "path-secret", "header-secret", "query-secret",
		"body-secret", "response-secret", "response-body-secret",
	} {
		if strings.Contains(content, secret) {
			t.Errorf("log file leaked secret %q", secret)
		}
	}
	if !strings.Contains(content, "[REDACTED]") {
		t.Error("log file missing redaction marker")
	}
	if !strings.Contains(content, "foo=bar") {
		t.Error("log file lost non-sensitive query parameter")
	}
}
