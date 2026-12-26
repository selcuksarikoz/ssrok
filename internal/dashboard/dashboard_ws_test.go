package dashboard

import (
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ssrok/internal/constants"
	"ssrok/internal/types"

	"github.com/gorilla/websocket"
)

func TestDashboardWebSocketAuthAndOrigin(t *testing.T) {
	d := newStartedDashboard(t)
	wsURL := fmt.Sprintf("ws://127.0.0.1:%d/ws", d.port)
	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second}

	_, resp, err := dialer.Dial(wsURL, nil)
	if err == nil {
		t.Fatal("websocket dial without token should fail")
	}
	if resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated websocket status = %v, want 401", resp)
	}

	headers := http.Header{}
	headers.Set(constants.DashboardAuthHeader, d.AuthToken())
	headers.Set("Origin", "http://evil.example")
	_, resp, err = dialer.Dial(wsURL, headers)
	if err == nil {
		t.Fatal("websocket dial with evil origin should fail")
	}
	if resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("evil origin websocket status = %v, want 403", resp)
	}

	headers.Set("Origin", fmt.Sprintf("http://localhost:%d", d.port))
	conn, _, err := dialer.Dial(wsURL, headers)
	if err != nil {
		t.Fatalf("valid websocket dial failed: %v", err)
	}
	_ = conn.Close()
}

func TestDashboardWebSocketConcurrentBroadcast(t *testing.T) {
	d := newStartedDashboard(t)
	wsURL := fmt.Sprintf("ws://127.0.0.1:%d/ws", d.port)
	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second}
	origin := fmt.Sprintf("http://localhost:%d", d.port)

	for i := 0; i < 10; i++ {
		d.AddLog(types.HTTPLog{ID: fmt.Sprintf("seed-%d", i), Method: "GET", Path: "/seed"})
	}

	const clientCount = 3
	clients := make([]*websocket.Conn, 0, clientCount)
	for i := 0; i < clientCount; i++ {
		headers := http.Header{}
		headers.Set(constants.DashboardAuthHeader, d.AuthToken())
		headers.Set("Origin", origin)
		conn, _, err := dialer.Dial(wsURL, headers)
		if err != nil {
			t.Fatalf("dial client %d: %v", i, err)
		}
		clients = append(clients, conn)
	}
	defer func() {
		for _, conn := range clients {
			_ = conn.Close()
		}
	}()

	var received int64
	var readers sync.WaitGroup
	for _, conn := range clients {
		readers.Add(1)
		go func(c *websocket.Conn) {
			defer readers.Done()
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			for {
				if _, _, err := c.ReadMessage(); err != nil {
					return
				}
				atomic.AddInt64(&received, 1)
			}
		}(conn)
	}

	var writers sync.WaitGroup
	for g := 0; g < 8; g++ {
		writers.Add(1)
		go func(worker int) {
			defer writers.Done()
			for i := 0; i < 20; i++ {
				d.AddLog(types.HTTPLog{
					ID:     fmt.Sprintf("w%d-%d", worker, i),
					Method: "POST",
					Path:   "/concurrent",
					Request: types.RequestDetails{
						Headers: map[string][]string{"Authorization": {"Bearer should-not-leak"}},
						Body:    `{"password":"should-not-leak"}`,
					},
				})
				d.AddSecurityEvent(types.SecurityEvent{
					ID:        fmt.Sprintf("s%d-%d", worker, i),
					EventType: "test",
					Details:   "concurrent",
				})
			}
		}(g)
	}
	writers.Wait()

	readers.Wait()
	if atomic.LoadInt64(&received) == 0 {
		t.Fatal("websocket clients received no broadcasts")
	}

	d.mu.RLock()
	for _, entry := range d.logs {
		if len(entry.Request.Headers["Authorization"]) > 0 && entry.Request.Headers["Authorization"][0] != redactedValue {
			d.mu.RUnlock()
			t.Fatal("sensitive header broadcasted without redaction")
		}
	}
	d.mu.RUnlock()

	// Abrupt disconnect should be removed safely when broadcasts fail.
	headers := http.Header{}
	headers.Set(constants.DashboardAuthHeader, d.AuthToken())
	headers.Set("Origin", origin)
	conn, _, err := dialer.Dial(wsURL, headers)
	if err != nil {
		t.Fatalf("dial disconnect client: %v", err)
	}
	_ = conn.Close()
	for i := 0; i < 20; i++ {
		d.AddLog(types.HTTPLog{ID: fmt.Sprintf("after-close-%d", i), Path: "/close"})
	}
	if err := d.Stop(); err != nil {
		t.Fatalf("stop dashboard: %v", err)
	}
}
