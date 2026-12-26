package tunnel

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ssrok/internal/constants"
)

type loadBackend struct {
	addr      string
	ln        net.Listener
	wg        sync.WaitGroup
	active    int64
	response  []byte
	closeOnce sync.Once
}

func startLoadBackend(tb testing.TB, responseBody string) *loadBackend {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatalf("listen backend: %v", err)
	}
	raw := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(responseBody), responseBody,
	)
	b := &loadBackend{addr: ln.Addr().String(), ln: ln, response: []byte(raw)}
	b.wg.Add(1)
	go b.serve()
	tb.Cleanup(b.close)
	return b
}

func (b *loadBackend) serve() {
	defer b.wg.Done()
	for {
		conn, err := b.ln.Accept()
		if err != nil {
			return
		}
		b.wg.Add(1)
		atomic.AddInt64(&b.active, 1)
		go func(c net.Conn) {
			defer b.wg.Done()
			defer atomic.AddInt64(&b.active, -1)
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(15 * time.Second))
			req, err := http.ReadRequest(bufio.NewReader(c))
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, req.Body)
			_, _ = c.Write(b.response)
		}(conn)
	}
}

func (b *loadBackend) close() {
	b.closeOnce.Do(func() {
		_ = b.ln.Close()
		b.wg.Wait()
	})
}

func (b *loadBackend) waitIdle(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if atomic.LoadInt64(&b.active) == 0 {
			return true
		}
		time.Sleep(time.Millisecond)
	}
	return atomic.LoadInt64(&b.active) == 0
}

func buildProxyPayload(method, path, requestBody string) []byte {
	raw := fmt.Sprintf(
		"%s %s HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		method, path, len(requestBody), requestBody,
	)
	payload := make([]byte, 1+len(raw))
	payload[0] = constants.StreamTypeProxy
	copy(payload[1:], raw)
	return payload
}

func runCapturedStream(tn *Tunnel, payload []byte, timeout time.Duration) error {
	clientConn, serverConn := net.Pipe()
	deadline := time.Now().Add(timeout)
	_ = clientConn.SetDeadline(deadline)

	done := make(chan struct{})
	go func() {
		tn.handleStream(serverConn)
		close(done)
	}()

	writeErrCh := make(chan error, 1)
	go func() {
		_, err := clientConn.Write(payload)
		writeErrCh <- err
	}()

	_, readErr := io.Copy(io.Discard, clientConn)
	_ = clientConn.Close()
	select {
	case <-done:
	case <-time.After(timeout):
		return fmt.Errorf("handleStream timed out after %s", timeout)
	}
	if err := <-writeErrCh; err != nil {
		return fmt.Errorf("write request: %w", err)
	}
	if readErr != nil {
		return fmt.Errorf("read response: %w", readErr)
	}
	return nil
}
