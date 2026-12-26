package dashboard

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"ssrok/internal/constants"
	"ssrok/internal/types"
)

func newBenchDashboard(b *testing.B, startServer bool) (*Dashboard, string) {
	b.Helper()
	port := 0
	if startServer {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			b.Fatalf("listen: %v", err)
		}
		port = ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
	}
	d := New(port, "https://public.example", nil, "")
	if startServer {
		if err := d.Start(); err != nil {
			b.Fatalf("start dashboard: %v", err)
		}
	}
	b.Cleanup(func() { _ = d.Stop() })
	return d, fmt.Sprintf("ws://127.0.0.1:%d/ws", port)
}

func dialBenchWebSocket(b *testing.B, d *Dashboard, wsURL string, wantClients int) {
	b.Helper()
	headers := http.Header{}
	headers.Set(constants.DashboardAuthHeader, d.AuthToken())
	headers.Set("Origin", fmt.Sprintf("http://localhost:%d", d.port))
	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second}
	conn, _, err := dialer.Dial(wsURL, headers)
	if err != nil {
		b.Fatalf("dial websocket: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		d.clientsMu.RLock()
		count := len(d.clients)
		d.clientsMu.RUnlock()
		if count >= wantClients {
			break
		}
		if time.Now().After(deadline) {
			_ = conn.Close()
			b.Fatalf("websocket client not registered: have %d, want %d", count, wantClients)
		}
		time.Sleep(time.Millisecond)
	}
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}()
	b.Cleanup(func() {
		_ = conn.Close()
		select {
		case <-readerDone:
		case <-time.After(time.Second):
		}
	})
}

func benchLogEntry() types.HTTPLog {
	return types.HTTPLog{
		ID:         "bench-log-id",
		Method:     "POST",
		Path:       "/api/bench",
		StatusCode: 200,
		Duration:   time.Millisecond,
		Timestamp:  time.Unix(1700000000, 0),
		UserAgent:  "bench-agent",
		ClientIP:   "127.0.0.1",
		Request: types.RequestDetails{
			Headers: map[string][]string{
				"Content-Type":  {"application/json"},
				"Authorization": {"Bearer bench-secret"},
			},
			QueryParams: map[string][]string{"page": {"1"}},
			Body:        `{"user":"alice","password":"bench-secret"}`,
		},
		Response: types.ResponseDetails{
			Headers: map[string][]string{"Content-Type": {"application/json"}},
			Body:    `{"ok":true}`,
		},
	}
}

func BenchmarkDashboardAddLogNoClients(b *testing.B) {
	b.Setenv(constants.DashboardCaptureBodiesEnv, "1")
	d, _ := newBenchDashboard(b, false)
	entry := benchLogEntry()
	d.AddLog(entry)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		d.AddLog(entry)
	}
}

func BenchmarkDashboardAddLogWithWebSocketClient(b *testing.B) {
	b.Setenv(constants.DashboardCaptureBodiesEnv, "1")
	d, wsURL := newBenchDashboard(b, true)
	dialBenchWebSocket(b, d, wsURL, 1)
	entry := benchLogEntry()
	d.AddLog(entry)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		d.AddLog(entry)
	}
}

func BenchmarkDashboardAddLogLargeBody(b *testing.B) {
	b.Setenv(constants.DashboardCaptureBodiesEnv, "1")
	d, _ := newBenchDashboard(b, false)
	entry := benchLogEntry()
	body := `{"user":"alice","password":"bench-secret","data":"` +
		strings.Repeat("x", constants.DashboardMaxBodyBytes) + `"}`
	entry.Request.Body = body
	entry.Response.Body = body
	d.AddLog(entry)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		d.AddLog(entry)
	}
}

func BenchmarkDashboardBroadcastWebSocket(b *testing.B) {
	for _, clients := range []int{0, 1, 4} {
		b.Run(fmt.Sprintf("clients=%d", clients), func(b *testing.B) {
			d, wsURL := newBenchDashboard(b, clients > 0)
			for i := 0; i < clients; i++ {
				dialBenchWebSocket(b, d, wsURL, i+1)
			}
			payload := []byte(`{"id":"bench-log-id","method":"POST","path":"/api/bench","status_code":200}`)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				d.broadcast(payload)
			}
		})
	}
}

func BenchmarkDashboardSanitizeLogEntry(b *testing.B) {
	b.Setenv(constants.DashboardCaptureBodiesEnv, "1")
	entry := benchLogEntry()
	entry.Request.Body = `{"user":"alice","password":"bench-secret","nested":{"token":"abc"}}`
	entry.Response.Body = `{"ok":true,"session_id":"session-secret"}`
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = sanitizeLogEntry(entry)
	}
}
