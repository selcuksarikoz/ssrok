package tunnel

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ssrok/internal/constants"
	"ssrok/internal/dashboard"
	"ssrok/internal/types"
)

func startStressDashboard(t *testing.T) *dashboard.Dashboard {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dashboard: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	d := dashboard.New(port, "", nil, "")
	if err := d.Start(); err != nil {
		t.Fatalf("start dashboard: %v", err)
	}
	return d
}

func fetchStressDashboardLogs(t *testing.T, d *dashboard.Dashboard) []types.HTTPLog {
	t.Helper()
	transport := &http.Transport{DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: 5 * time.Second, Transport: transport}
	req, err := http.NewRequest(http.MethodGet, d.GetURL()+"/api/logs", nil)
	if err != nil {
		t.Fatalf("new logs request: %v", err)
	}
	req.Header.Set(constants.DashboardAuthHeader, d.AuthToken())
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("fetch dashboard logs: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("dashboard logs status = %d, want 200", resp.StatusCode)
	}
	var logs []types.HTTPLog
	if err := json.NewDecoder(resp.Body).Decode(&logs); err != nil {
		t.Fatalf("decode dashboard logs: %v", err)
	}
	return logs
}

func waitForTunnelGoroutines(t *testing.T, max int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		got := runtime.NumGoroutine()
		if got <= max {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutine count %d exceeds bound %d after stress cleanup", got, max)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestTunnelConcurrentStreamsBoundedGoroutinesAndMemory(t *testing.T) {
	t.Setenv(constants.DashboardCaptureBodiesEnv, "1")
	runtime.GC()
	runtime.GC()
	baselineG := runtime.NumGoroutine()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	const dataSize = constants.MaxLogBufferSize * 2
	requestBody := `{"user":"alice","password":"supersecret","data":"` +
		strings.Repeat("a", dataSize) + `"}`
	responseBody := `{"ok":true,"token":"resptoken","data":"` +
		strings.Repeat("b", dataSize) + `"}`
	backend := startLoadBackend(t, responseBody)
	dash := startStressDashboard(t)
	stopped := false
	defer func() {
		if !stopped {
			_ = dash.Stop()
		}
	}()

	tn := NewTunnel("stress-uuid", nil, 0, false, false)
	tn.localAddr = backend.addr
	tn.SetDashboard(dash)
	payload := buildProxyPayload("POST", "/stress", requestBody)

	if err := runCapturedStream(tn, payload, 15*time.Second); err != nil {
		t.Fatalf("warmup stream: %v", err)
	}

	const concurrent = 24
	var wg sync.WaitGroup
	errs := make(chan error, concurrent)
	for i := 0; i < concurrent; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if err := runCapturedStream(tn, payload, 15*time.Second); err != nil {
				errs <- fmt.Errorf("stream %d: %w", idx, err)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	if got := atomic.LoadInt64(&tn.TotalReqs); got != concurrent+1 {
		t.Fatalf("TotalReqs = %d, want %d", got, concurrent+1)
	}
	if got := atomic.LoadInt64(&tn.ActiveConns); got != 0 {
		t.Fatalf("ActiveConns = %d, want 0", got)
	}
	if !backend.waitIdle(5 * time.Second) {
		t.Fatal("backend still has active connections")
	}

	logs := fetchStressDashboardLogs(t, dash)
	if len(logs) != concurrent+1 {
		t.Fatalf("dashboard retained %d logs, want %d", len(logs), concurrent+1)
	}
	bodyLimit := constants.DashboardMaxBodyBytes + len("\n...[truncated]") + 64
	for _, entry := range logs {
		if len(entry.Request.Body) == 0 || len(entry.Request.Body) > bodyLimit {
			t.Fatalf("request body retained %d bytes, limit %d", len(entry.Request.Body), bodyLimit)
		}
		if len(entry.Response.Body) == 0 || len(entry.Response.Body) > bodyLimit {
			t.Fatalf("response body retained %d bytes, limit %d", len(entry.Response.Body), bodyLimit)
		}
		if strings.Contains(entry.Request.Body, "supersecret") ||
			strings.Contains(entry.Response.Body, "resptoken") {
			t.Fatal("sensitive body value retained after redaction")
		}
		auth := entry.Request.Headers["Authorization"]
		if len(auth) != 1 || auth[0] != "[REDACTED]" {
			t.Fatalf("Authorization header not redacted: %v", auth)
		}
	}
	logs = nil

	if err := dash.Stop(); err != nil {
		t.Fatalf("stop dashboard: %v", err)
	}
	stopped = true
	backend.close()
	waitForTunnelGoroutines(t, baselineG+2, 3*time.Second)

	runtime.GC()
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	const maxHeapDelta = 16 << 20
	if after.HeapAlloc > before.HeapAlloc+maxHeapDelta {
		t.Fatalf("heap grew by %d bytes, want <= %d", after.HeapAlloc-before.HeapAlloc, maxHeapDelta)
	}
}
