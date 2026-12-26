package utils

import (
	"net/url"
	"strings"
	"testing"
)

func TestNormalizeServerURLDoesNotAutoSkipTLS(t *testing.T) {
	t.Setenv("SSROK_INSECURE_TLS", "")

	inputs := []string{
		"https://localhost.evil.com",
		"https://example.onrender.com",
		"https://evil.com/localhost?next=.railway.app",
		"https://evil.com/?host=.fly.io",
		"https://127.0.0.1.evil.com",
		"http://localhost:8080/",
		"ftp://example.com",
	}

	for _, input := range inputs {
		got, skip := NormalizeServerURL(input)
		if skip {
			t.Errorf("NormalizeServerURL(%q) skipped TLS verification without opt-in", input)
		}
		if strings.HasSuffix(got, "/") {
			t.Errorf("NormalizeServerURL(%q) = %q, trailing slash not trimmed", input, got)
		}
	}

	got, skip := NormalizeServerURL("https://example.com/")
	if got != "https://example.com" || skip {
		t.Fatalf("NormalizeServerURL normalized = (%q, %v), want (https://example.com, false)", got, skip)
	}
}

func TestNormalizeServerURLExplicitInsecureOptIn(t *testing.T) {
	t.Setenv("SSROK_INSECURE_TLS", "1")

	if _, skip := NormalizeServerURL("https://example.com"); !skip {
		t.Fatal("expected explicit opt-in to skip TLS verification for https URL")
	}
	if _, skip := NormalizeServerURL("http://example.com"); skip {
		t.Fatal("http URL should not set skipTLSVerify")
	}

	t.Setenv("SSROK_INSECURE_TLS", "true")
	if _, skip := NormalizeServerURL("https://example.com"); skip {
		t.Fatal("only SSROK_INSECURE_TLS=1 should enable skipTLSVerify")
	}
}

func TestConstructWSURLEscapesTokenAndPreservesQuery(t *testing.T) {
	uuid := "11111111-1111-1111-1111-111111111111"
	token := "tok en&x=1?y=2#frag/+"
	raw := "https://example.com/" + uuid + "?foo=bar&token=old"

	ws := ConstructWSURL(raw, token, uuid)
	parsed, err := url.Parse(ws)
	if err != nil {
		t.Fatalf("url.Parse(%q): %v", ws, err)
	}
	if parsed.Scheme != "wss" {
		t.Errorf("scheme = %q, want wss", parsed.Scheme)
	}
	if parsed.Path != "/ws/"+uuid {
		t.Errorf("path = %q, want /ws/%s", parsed.Path, uuid)
	}
	query := parsed.Query()
	if query.Get("token") != token {
		t.Errorf("token = %q, want %q", query.Get("token"), token)
	}
	if query.Get("foo") != "bar" {
		t.Errorf("existing query foo = %q, want bar", query.Get("foo"))
	}
	if strings.Count(parsed.RawQuery, "token=") != 1 {
		t.Errorf("raw query = %q, want single token parameter", parsed.RawQuery)
	}
}

func TestConstructWSURLDoesNotReplaceUUIDOutsidePath(t *testing.T) {
	uuid := "uuid-123"
	raw := "https://example.com/open?redirect=/" + uuid + "&note=/" + uuid

	ws := ConstructWSURL(raw, "token-value", uuid)
	parsed, err := url.Parse(ws)
	if err != nil {
		t.Fatalf("url.Parse(%q): %v", ws, err)
	}
	if parsed.Path != "/open" {
		t.Errorf("path = %q, want /open", parsed.Path)
	}
	query := parsed.Query()
	if query.Get("redirect") != "/"+uuid {
		t.Errorf("redirect = %q, want /%s", query.Get("redirect"), uuid)
	}
	if query.Get("note") != "/"+uuid {
		t.Errorf("note = %q, want /%s", query.Get("note"), uuid)
	}
	if query.Get("token") != "token-value" {
		t.Errorf("token = %q, want token-value", query.Get("token"))
	}
}

func TestConstructWSURLDerivesUUIDAndSchemes(t *testing.T) {
	uuid := "22222222-2222-2222-2222-222222222222"
	ws := ConstructWSURL("http://example.com/"+uuid, "abc", "")
	parsed, err := url.Parse(ws)
	if err != nil {
		t.Fatalf("url.Parse(%q): %v", ws, err)
	}
	if parsed.Scheme != "ws" || parsed.Path != "/ws/"+uuid || parsed.Query().Get("token") != "abc" {
		t.Fatalf("unexpected WS URL: %q", ws)
	}
}
