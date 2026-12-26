package tunnel

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"ssrok/internal/constants"
	"ssrok/internal/dashboard"
	"ssrok/internal/types"
)

func TestHeaderCaptureWriterStopsAtHeaders(t *testing.T) {
	headers := "GET / HTTP/1.1\r\nHost: example\r\n\r\n"
	body := strings.Repeat("body-data", 500)

	var buf bytes.Buffer
	w := &headerCaptureWriter{buf: &buf, limit: 1024}
	payload := headers + body
	n, err := w.Write([]byte(payload))
	if err != nil || n != len(payload) {
		t.Fatalf("Write = %d, %v; want %d, nil", n, err, len(payload))
	}
	if buf.String() != headers {
		t.Fatalf("captured %d bytes, want headers only %d", buf.Len(), len(headers))
	}
	if _, err := w.Write([]byte("later body")); err != nil {
		t.Fatalf("second write: %v", err)
	}
	if buf.String() != headers {
		t.Fatal("writer captured data after header terminator")
	}

	var split bytes.Buffer
	sw := &headerCaptureWriter{buf: &split, limit: 1024}
	if _, err := sw.Write([]byte("POST /x HTTP/1.1\r\nHo")); err != nil {
		t.Fatal(err)
	}
	if _, err := sw.Write([]byte("st: example\r\n\r\npayload")); err != nil {
		t.Fatal(err)
	}
	if split.String() != "POST /x HTTP/1.1\r\nHost: example\r\n\r\n" {
		t.Fatalf("split capture = %q", split.String())
	}

	var limited bytes.Buffer
	lw := &headerCaptureWriter{buf: &limited, limit: 8}
	if _, err := lw.Write([]byte(strings.Repeat("x", 32))); err != nil {
		t.Fatal(err)
	}
	if limited.Len() != 8 {
		t.Fatalf("limited capture len = %d, want 8", limited.Len())
	}
}

func runProxyCapture(t *testing.T, captureEnv, reqBody, respBody string) types.HTTPLog {
	t.Helper()
	t.Setenv(constants.DashboardCaptureBodiesEnv, captureEnv)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	responseRaw := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		len(respBody), respBody,
	)
	accepted := make(chan struct{})
	go func() {
		defer close(accepted)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err == nil {
			_, _ = io.Copy(io.Discard, req.Body)
		}
		_, _ = conn.Write([]byte(responseRaw))
	}()

	d, err := newTestDashboardForCapture(t)
	if err != nil {
		t.Fatalf("start dashboard: %v", err)
	}
	defer d.Stop()

	tn := NewTunnel("capture-uuid", nil, 0, false, false)
	tn.localAddr = ln.Addr().String()
	tn.SetDashboard(d)

	clientStream, serverStream := net.Pipe()
	_ = clientStream.SetDeadline(time.Now().Add(5 * time.Second))
	done := make(chan struct{})
	go func() {
		defer close(done)
		tn.handleStream(serverStream)
	}()

	requestRaw := fmt.Sprintf(
		"POST /api/test?x=1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-token\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		len(reqBody), reqBody,
	)
	writeErr := make(chan error, 1)
	go func() {
		_, err := clientStream.Write(append([]byte{constants.StreamTypeProxy}, []byte(requestRaw)...))
		writeErr <- err
	}()

	_, _ = io.ReadAll(clientStream)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handleStream did not finish")
	}
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("local server did not accept request")
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("write request: %v", err)
	}

	logs, err := fetchDashboardLogs(d)
	if err != nil {
		t.Fatalf("fetch dashboard logs: %v", err)
	}
	if len(logs) == 0 {
		t.Fatal("dashboard did not receive a log entry")
	}
	return logs[len(logs)-1]
}

func newTestDashboardForCapture(t *testing.T) (*dashboard.Dashboard, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	d := dashboard.New(port, "", nil, "")
	if err := d.Start(); err != nil {
		return nil, err
	}
	return d, nil
}

func fetchDashboardLogs(d *dashboard.Dashboard) ([]types.HTTPLog, error) {
	req, err := http.NewRequest(http.MethodGet, d.GetURL()+"/api/logs", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set(constants.DashboardAuthHeader, d.AuthToken())
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("dashboard logs status %d", resp.StatusCode)
	}
	var logs []types.HTTPLog
	if err := json.NewDecoder(resp.Body).Decode(&logs); err != nil {
		return nil, err
	}
	return logs, nil
}

func TestHandleStreamBodyCapturePolicy(t *testing.T) {
	reqBody := `{"password":"secret123","user":"alice"}`
	respBody := `{"ok":true,"token":"resp-secret"}`

	disabled := runProxyCapture(t, "0", reqBody, respBody)
	if disabled.Method != "POST" || disabled.Path != "/api/test" || disabled.StatusCode != 200 {
		t.Fatalf("metadata lost with capture disabled: %+v", disabled)
	}
	if disabled.Request.Body != "" || disabled.Response.Body != "" {
		t.Fatalf("bodies captured while disabled: req=%q resp=%q", disabled.Request.Body, disabled.Response.Body)
	}
	if got := disabled.Request.Headers["Authorization"]; len(got) != 1 || got[0] != "[REDACTED]" {
		t.Fatalf("Authorization not redacted: %v", got)
	}
	if got := disabled.Request.Headers["Content-Type"]; len(got) != 1 || got[0] != "application/json" {
		t.Fatalf("request headers lost: %v", got)
	}
	if got := disabled.Response.Headers["Content-Type"]; len(got) != 1 || got[0] != "application/json" {
		t.Fatalf("response headers lost: %v", got)
	}

	enabled := runProxyCapture(t, "1", reqBody, respBody)
	if !strings.Contains(enabled.Request.Body, "alice") || strings.Contains(enabled.Request.Body, "secret123") {
		t.Fatalf("enabled request body wrong: %q", enabled.Request.Body)
	}
	if !strings.Contains(enabled.Response.Body, "ok") || strings.Contains(enabled.Response.Body, "resp-secret") {
		t.Fatalf("enabled response body wrong: %q", enabled.Response.Body)
	}

	largeReq := `{"user":"alice","data":"` + strings.Repeat("a", constants.MaxLogBufferSize*2) + `"}`
	largeResp := `{"ok":true,"data":"` + strings.Repeat("b", constants.MaxLogBufferSize*2) + `"}`
	large := runProxyCapture(t, "1", largeReq, largeResp)
	if len(large.Request.Body) == 0 || len(large.Request.Body) > constants.DashboardMaxBodyBytes+len("\n...[truncated]")+32 {
		t.Fatalf("large request body not bounded: %d", len(large.Request.Body))
	}
	if !strings.Contains(large.Request.Body, "[truncated]") {
		t.Fatal("large request body missing truncation marker")
	}
	if len(large.Response.Body) == 0 || len(large.Response.Body) > constants.DashboardMaxBodyBytes+len("\n...[truncated]") {
		t.Fatalf("large response body not bounded: %d", len(large.Response.Body))
	}
	if !strings.Contains(large.Response.Body, "[truncated]") {
		t.Fatal("large response body missing truncation marker")
	}
}
