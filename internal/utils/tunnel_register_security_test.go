package utils

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ssrok/internal/types"
)

func TestRegisterTunnelJoinsURLAndParsesResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %q, want POST", r.Method)
		}
		if r.URL.Path != "/register" {
			t.Errorf("path = %q, want /register", r.URL.Path)
		}
		var cfg types.ConfigRequest
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if cfg.Port != 3000 {
			t.Errorf("port = %d, want 3000", cfg.Port)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(types.ConfigResponse{
			UUID:  "test-uuid",
			URL:   "http://example.com/test-uuid",
			Token: "test-token",
		})
	}))
	defer srv.Close()

	resp, err := RegisterTunnel(srv.URL+"/", types.ConfigRequest{Port: 3000}, false)
	if err != nil {
		t.Fatalf("RegisterTunnel() error = %v", err)
	}
	if resp.UUID != "test-uuid" || resp.Token != "test-token" {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestRegisterTunnelLimitsAndSanitizesErrorBody(t *testing.T) {
	body := strings.Repeat("A", 5000) + "\x1b[31m\x00\ncontrol"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	_, err := RegisterTunnel(srv.URL, types.ConfigRequest{Port: 3000}, false)
	if err == nil {
		t.Fatal("expected error for non-200 response")
	}
	msg := err.Error()
	if !strings.Contains(msg, "status 400") {
		t.Errorf("error = %q, want status 400", msg)
	}
	if len(msg) > maxRegisterErrorDisplay+64 {
		t.Errorf("error message too long: %d bytes", len(msg))
	}
	for _, forbidden := range []string{"\x00", "\x1b"} {
		if strings.Contains(msg, forbidden) {
			t.Errorf("error contains control character %q", forbidden)
		}
	}
}

func TestRegisterTunnelRejectsOversizedResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"uuid":"` + strings.Repeat("A", maxRegisterResponseBody) + `"}`))
	}))
	defer srv.Close()

	_, err := RegisterTunnel(srv.URL, types.ConfigRequest{Port: 3000}, false)
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("expected response too large error, got %v", err)
	}
}

func TestRegisterTunnelRejectsInvalidScheme(t *testing.T) {
	if _, err := RegisterTunnel("ftp://example.com", types.ConfigRequest{Port: 3000}, false); err == nil {
		t.Fatal("expected unsupported scheme error")
	}
}
