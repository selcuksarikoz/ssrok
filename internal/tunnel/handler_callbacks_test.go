package tunnel

import (
	"net"
	"sync"
	"testing"
	"time"

	"ssrok/internal/constants"
	"ssrok/internal/dashboard"
)

func TestHandleStreamDispatchesCallbacks(t *testing.T) {
	run := func(t *testing.T, msg string) (string, string) {
		t.Helper()
		tn := NewTunnel("test-uuid", nil, 3000, false, false)
		logCh := make(chan string, 1)
		secCh := make(chan string, 1)
		tn.SetLogCallback(func(s string) { logCh <- s })
		tn.SetSecurityCallback(func(s string) { secCh <- s })

		client, server := net.Pipe()
		writeErr := make(chan error, 1)
		go func() {
			payload := append([]byte{constants.StreamTypeLog}, []byte(msg)...)
			_, err := client.Write(payload)
			_ = client.Close()
			writeErr <- err
		}()
		tn.handleStream(server)
		if err := <-writeErr; err != nil {
			t.Fatalf("write stream: %v", err)
		}

		select {
		case got := <-logCh:
			return got, "log"
		case got := <-secCh:
			return got, "security"
		case <-time.After(time.Second):
			t.Fatal("callback not invoked")
			return "", ""
		}
	}

	if got, kind := run(t, "plain log message"); kind != "log" || got != "plain log message" {
		t.Fatalf("log dispatch = %q (%s)", got, kind)
	}
	if got, kind := run(t, "🔒 security event"); kind != "security" || got != "🔒 security event" {
		t.Fatalf("security dispatch = %q (%s)", got, kind)
	}
	if got, kind := run(t, "⛔ blocked event"); kind != "security" || got != "⛔ blocked event" {
		t.Fatalf("blocked dispatch = %q (%s)", got, kind)
	}
}

func TestTunnelCallbackAndDashboardAccessorsRace(t *testing.T) {
	tn := NewTunnel("race-uuid", nil, 3000, false, false)
	dash := dashboard.New(0, "", nil, "")
	defer dash.Stop()

	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				tn.SetLogCallback(func(string) {})
				tn.SetSecurityCallback(func(string) {})
				tn.SetDashboard(dash)
				_ = tn.logCallback()
				_ = tn.securityCallback()
				if got := tn.currentDashboard(); got != dash {
					t.Errorf("unexpected dashboard pointer")
				}
				if tn.closed() {
					t.Errorf("tunnel should not be closed yet")
				}
			}
		}()
	}
	wg.Wait()

	if err := tn.Close(); err != nil {
		t.Fatalf("close tunnel: %v", err)
	}
	if !tn.closed() {
		t.Fatal("tunnel should be closed after Close")
	}
}
