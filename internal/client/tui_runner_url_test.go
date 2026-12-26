package client

import (
	"errors"
	"net/url"
	"strings"
	"testing"
)

func TestIsLoopbackHost(t *testing.T) {
	tests := []struct {
		host string
		want bool
	}{
		{"localhost", true},
		{"LOCALHOST", true},
		{"localhost.", true},
		{"127.0.0.1", true},
		{"127.1.2.3", true},
		{"::1", true},
		{"[::1]", false},
		{"example.com", false},
		{"localhost.evil.com", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := isLoopbackHost(tt.host); got != tt.want {
			t.Fatalf("isLoopbackHost(%q) = %v, want %v", tt.host, got, tt.want)
		}
	}
}

func TestValidateServerURL(t *testing.T) {
	t.Setenv(allowPlainHTTPEnv, "")
	tests := []struct {
		name        string
		raw         string
		wantWarning bool
		wantErr     bool
	}{
		{"loopback http", "http://localhost:8080", false, false},
		{"loopback ip", "http://127.0.0.1:8080", false, false},
		{"loopback ipv6", "http://[::1]:8080", false, false},
		{"https remote", "https://example.com", false, false},
		{"remote http", "http://example.com", false, true},
		{"substring spoof", "http://localhost.evil.com", false, true},
		{"query spoof", "http://example.com/?next=localhost", false, true},
		{"unsupported scheme", "ftp://example.com", false, true},
		{"missing host", "http://", false, true},
		{"bad url", "://bad", false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			warning, err := validateServerURL(tt.raw)
			if (err != nil) != tt.wantErr {
				t.Fatalf("validateServerURL(%q) err = %v, wantErr %v", tt.raw, err, tt.wantErr)
			}
			if (warning != "") != tt.wantWarning {
				t.Fatalf("validateServerURL(%q) warning = %q, wantWarning %v", tt.raw, warning, tt.wantWarning)
			}
		})
	}

	t.Setenv(allowPlainHTTPEnv, "1")
	warning, err := validateServerURL("http://example.com")
	if err != nil || warning == "" || !strings.Contains(warning, "unencrypted") {
		t.Fatalf("allow-http override = (%q, %v)", warning, err)
	}
}

func TestShouldFallbackToHTTPS(t *testing.T) {
	networkErr := &url.Error{Op: "Post", URL: "http://example.com/register", Err: errors.New("connection refused")}
	statusErr := errors.New("server returned status 400: bad request")

	tests := []struct {
		name string
		url  string
		err  error
		want bool
	}{
		{"nil", "http://example.com", nil, false},
		{"status error", "http://example.com", statusErr, false},
		{"network error http", "http://example.com", networkErr, true},
		{"network error https", "https://example.com", networkErr, false},
		{"plain error http", "http://example.com", errors.New("boom"), false},
	}
	for _, tt := range tests {
		if got := shouldFallbackToHTTPS(tt.url, tt.err); got != tt.want {
			t.Fatalf("%s: shouldFallbackToHTTPS = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestUpgradeHTTPToHTTPS(t *testing.T) {
	got, err := upgradeHTTPToHTTPS("http://example.com:8080/base?x=1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "https://example.com:8080/base?x=1" {
		t.Fatalf("upgrade = %q", got)
	}
	got, err = upgradeHTTPToHTTPS("https://example.com/base")
	if err != nil || got != "https://example.com/base" {
		t.Fatalf("https upgrade = (%q, %v)", got, err)
	}
}

func TestBuildMagicURL(t *testing.T) {
	token := "a&b=c?d /:8080"
	got, err := buildMagicURL("https://example.com/uuid?foo=bar", token)
	if err != nil {
		t.Fatalf("buildMagicURL error: %v", err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatalf("result not parseable: %v", err)
	}
	if u.Query().Get("token") != token {
		t.Fatalf("token = %q, want %q", u.Query().Get("token"), token)
	}
	if u.Query().Get("foo") != "bar" {
		t.Fatalf("existing query lost: %q", u.RawQuery)
	}

	if _, err := buildMagicURL("/relative", token); err == nil {
		t.Fatal("expected error for relative URL")
	}
	if _, err := buildMagicURL("://bad", token); err == nil {
		t.Fatal("expected error for malformed URL")
	}
}

func TestStripPort8080(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"http://example.com:8080/uuid?token=abc:8080", "http://example.com/uuid?token=abc:8080"},
		{"http://example.com:9090/x", "http://example.com:9090/x"},
		{"http://[::1]:8080/x", "http://[::1]/x"},
		{"http://example.com/x", "http://example.com/x"},
		{"not a url", "not a url"},
	}
	for _, tt := range tests {
		if got := stripPort8080(tt.in); got != tt.want {
			t.Fatalf("stripPort8080(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestDashboardURLWithToken(t *testing.T) {
	got := dashboardURLWithToken("http://localhost:31331", "a&b=c")
	u, err := url.Parse(got)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	if u.Query().Get("token") != "a&b=c" {
		t.Fatalf("token = %q", u.Query().Get("token"))
	}
	if strings.Contains(got, "token=a&b") {
		t.Fatalf("token was not escaped: %q", got)
	}
	if unchanged := dashboardURLWithToken("http://localhost:31331", ""); unchanged != "http://localhost:31331" {
		t.Fatalf("empty token changed url: %q", unchanged)
	}
}
