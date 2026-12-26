package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"ssrok/internal/constants"

	"ssrok/internal/session"
)

type healthFakeStore struct {
	keepAliveErr error
	called       bool
}

func (f *healthFakeStore) Save(*session.Session)               {}
func (f *healthFakeStore) Get(string) (*session.Session, bool) { return nil, false }
func (f *healthFakeStore) Delete(string)                       {}
func (f *healthFakeStore) OnExpire(func(string))               {}
func (f *healthFakeStore) Close() error                        { return nil }
func (f *healthFakeStore) KeepAlive(context.Context) error {
	f.called = true
	return f.keepAliveErr
}

func TestHandleHealthyOK(t *testing.T) {
	store := &healthFakeStore{}
	s := &Server{Store: store}

	req := httptest.NewRequest(http.MethodGet, "/healthy", nil)
	rec := httptest.NewRecorder()
	s.HandleHealthy(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if !store.called {
		t.Fatal("expected Redis keepalive to be called")
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected cache-control: %q", rec.Header().Get("Cache-Control"))
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if body["status"] != "ok" {
		t.Fatalf("unexpected status body: %v", body)
	}
}

func TestHandleHealthyRedisFailure(t *testing.T) {
	store := &healthFakeStore{keepAliveErr: errors.New("redis down")}
	s := &Server{Store: store}

	req := httptest.NewRequest(http.MethodGet, "/healthy", nil)
	rec := httptest.NewRecorder()
	s.HandleHealthy(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", rec.Code)
	}
	if !store.called {
		t.Fatal("expected Redis keepalive attempt")
	}
}

func TestHandleHealthyHeadAndMethod(t *testing.T) {
	store := &healthFakeStore{}
	s := &Server{Store: store}

	req := httptest.NewRequest(http.MethodHead, "/healthy", nil)
	rec := httptest.NewRecorder()
	s.HandleHealthy(rec, req)
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("unexpected HEAD response: code=%d body=%q", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/healthy", nil)
	rec = httptest.NewRecorder()
	s.HandleHealthy(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rec.Code)
	}
}

func TestHealthRouteReturnsJSON(t *testing.T) {
	s := &Server{Store: &healthFakeStore{}}
	rec := httptest.NewRecorder()
	s.NewMux().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, constants.EndpointHealthy, nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("expected application/json, got %q", ct)
	}
}
