package session

import (
	"strings"
	"testing"
)

func TestParseRedisOptionsURL(t *testing.T) {
	opts, err := parseRedisOptions("redis://default:secret@redis.example.com:6380/2")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if opts.Addr != "redis.example.com:6380" {
		t.Fatalf("unexpected addr: %s", opts.Addr)
	}
	if opts.Username != "default" || opts.Password != "secret" || opts.DB != 2 {
		t.Fatalf("unexpected credentials/db: %+v", opts)
	}
}

func TestParseRedisOptionsTLS(t *testing.T) {
	opts, err := parseRedisOptions("rediss://default:secret@redis.example.com:6379")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if opts.TLSConfig == nil {
		t.Fatal("expected TLS config for rediss://")
	}
}

func TestParseRedisOptionsPlainHost(t *testing.T) {
	opts, err := parseRedisOptions("localhost")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if opts.Addr != "localhost:6379" {
		t.Fatalf("unexpected addr: %s", opts.Addr)
	}

	opts, err = parseRedisOptions("127.0.0.1:6380")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if opts.Addr != "127.0.0.1:6380" {
		t.Fatalf("unexpected addr: %s", opts.Addr)
	}
}

func TestParseRedisOptionsInvalidDoesNotLeakSecret(t *testing.T) {
	_, err := parseRedisOptions("redis://default:supersecret@[::1")
	if err == nil {
		t.Fatal("expected error for invalid Redis URL")
	}
	if strings.Contains(err.Error(), "supersecret") {
		t.Fatalf("error leaked password: %v", err)
	}
}

func TestParseRedisOptionsEmpty(t *testing.T) {
	if _, err := parseRedisOptions("  "); err == nil {
		t.Fatal("expected error for empty Redis URL")
	}
}
