package server

import (
	"net/http/httptest"
	"testing"
)

func TestPublicHost(t *testing.T) {
	s := &Server{Host: "ssrok.example.com", Port: "36553"}

	tests := []struct {
		name      string
		host      string
		forwarded string
		want      string
	}{
		{"forwarded host wins", "internal:36553", "ssrok.onrender.com", "ssrok.onrender.com"},
		{"first forwarded value", "internal", "a.example.com, b.example.com", "a.example.com"},
		{"request host", "localhost:8080", "", "localhost:8080"},
		{"invalid forwarded falls back to host", "ssrok.onrender.com", "evil.com/<x>", "ssrok.onrender.com"},
		{"all invalid uses config", "bad host", "", "ssrok.example.com:36553"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/register", nil)
			req.Host = tt.host
			if tt.forwarded != "" {
				req.Header.Set("X-Forwarded-Host", tt.forwarded)
			}
			if got := s.PublicHost(req, "https"); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestPublicHostConfigStandardPort(t *testing.T) {
	s := &Server{Host: "ssrok.example.com", Port: "443"}
	req := httptest.NewRequest("POST", "/register", nil)
	req.Host = ""
	if got := s.PublicHost(req, "https"); got != "ssrok.example.com" {
		t.Fatalf("got %q", got)
	}
}
