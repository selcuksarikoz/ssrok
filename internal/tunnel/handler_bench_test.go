package tunnel

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"ssrok/internal/constants"
	"ssrok/internal/dashboard"
)

func BenchmarkCaptureWriterHeaderOnly(b *testing.B) {
	payload := []byte("GET /bench HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret\r\n\r\n" +
		strings.Repeat("x", constants.MaxLogBufferSize))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		buf := GetBytesBuffer()
		w := newCaptureWriter(buf, false)
		_, _ = w.Write(payload)
		PutBytesBuffer(buf)
	}
}

func BenchmarkCaptureWriterWithBodies(b *testing.B) {
	body := strings.Repeat("x", constants.MaxLogBufferSize*2)
	payload := []byte("POST /bench HTTP/1.1\r\nHost: localhost\r\nContent-Length: " +
		strconv.Itoa(len(body)) + "\r\n\r\n" + body)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		buf := GetBytesBuffer()
		w := newCaptureWriter(buf, true)
		_, _ = w.Write(payload)
		PutBytesBuffer(buf)
	}
}

func BenchmarkHandleStreamProxyCapture(b *testing.B) {
	b.Setenv(constants.DashboardCaptureBodiesEnv, "1")
	responseBody := `{"ok":true,"token":"secret","data":"` +
		strings.Repeat("r", 1024) + `"}`
	backend := startLoadBackend(b, responseBody)
	dash := dashboard.New(0, "", nil, "")
	b.Cleanup(func() { _ = dash.Stop() })

	tn := NewTunnel("bench-uuid", nil, 0, false, false)
	tn.localAddr = backend.addr
	tn.SetDashboard(dash)
	requestBody := `{"user":"alice","password":"secret","data":"` +
		strings.Repeat("q", 1024) + `"}`
	payload := buildProxyPayload("POST", "/bench", requestBody)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := runCapturedStream(tn, payload, 5*time.Second); err != nil {
			b.Fatalf("stream %d failed: %v", i, err)
		}
	}
}
