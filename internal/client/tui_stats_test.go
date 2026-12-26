package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ssrok/internal/constants"
)

func TestDashboardStatsCacheTTL(t *testing.T) {
	c := newDashboardStatsCache(5 * time.Second)
	t0 := time.Unix(1000, 0)

	if got := c.active(t0); got != 0 {
		t.Fatalf("empty cache active = %d, want 0", got)
	}

	c.update(7, t0)
	if got := c.active(t0); got != 7 {
		t.Fatalf("active at t0 = %d, want 7", got)
	}
	if got := c.active(t0.Add(4 * time.Second)); got != 7 {
		t.Fatalf("active before ttl = %d, want 7", got)
	}
	if got := c.active(t0.Add(5*time.Second + time.Nanosecond)); got != 0 {
		t.Fatalf("active after ttl = %d, want 0", got)
	}

	c.update(-5, t0.Add(10*time.Second))
	if got := c.active(t0.Add(11 * time.Second)); got != 0 {
		t.Fatalf("negative active = %d, want 0", got)
	}
}

func TestMergeActive(t *testing.T) {
	tests := []struct {
		tunnel int64
		dash   int64
		want   int64
	}{
		{0, 0, 0},
		{3, 0, 3},
		{0, 4, 4},
		{5, 2, 5},
		{2, 9, 9},
	}
	for _, tt := range tests {
		if got := mergeActive(tt.tunnel, tt.dash); got != tt.want {
			t.Fatalf("mergeActive(%d, %d) = %d, want %d", tt.tunnel, tt.dash, got, tt.want)
		}
	}
}

func TestFetchDashboardActive(t *testing.T) {
	const token = "dashboard-secret"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/stats" {
			t.Errorf("path = %q, want /api/stats", r.URL.Path)
		}
		if got := r.Header.Get(constants.DashboardAuthHeader); got != token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"active_requests":4,"other":"ignored"}`))
	}))
	defer server.Close()

	client := &http.Client{Timeout: time.Second}
	value, err := fetchDashboardActive(context.Background(), client, server.URL, token)
	if err != nil {
		t.Fatalf("fetchDashboardActive error: %v", err)
	}
	if value != 4 {
		t.Fatalf("active = %d, want 4", value)
	}

	if _, err := fetchDashboardActive(context.Background(), client, server.URL, "wrong"); err == nil {
		t.Fatal("expected error for unauthorized response")
	}
}

func TestFetchDashboardActiveRejectsOversizedBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"active_requests":1}` + strings.Repeat(" ", maxDashboardStatsBody)))
	}))
	defer server.Close()

	if _, err := fetchDashboardActive(context.Background(), server.Client(), server.URL, ""); err == nil {
		t.Fatal("expected error for oversized stats body")
	}
}

func TestRunStatsPollerStopsOnCancel(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"active_requests":3}`))
	}))
	defer server.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(chan int64, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runStatsPoller(ctx, server.Client(), server.URL, "", 10*time.Millisecond, out)
	}()

	select {
	case got := <-out:
		if got != 3 {
			t.Fatalf("polled active = %d, want 3", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for polled stats")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("poller did not stop after cancel")
	}
}
