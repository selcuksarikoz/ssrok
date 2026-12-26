package tunnel

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConnectClientRedactsTokenInLog(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer srv.Close()

	secret := "super-secret-token-value"
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws/test-uuid?token=" + secret

	if _, err := ConnectClient(wsURL, "127.0.0.1:12345", "testsession", false, false, false); err == nil {
		t.Fatal("expected ConnectClient to fail against non-WebSocket server")
	}

	var logFile string
	err := filepath.WalkDir(home, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(path, ".log") {
			logFile = path
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if logFile == "" {
		t.Fatal("expected logger to create a log file")
	}

	data, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	if strings.Contains(content, secret) {
		t.Fatalf("log file leaked WebSocket token: %s", content)
	}
	if !strings.Contains(content, "[REDACTED]") {
		t.Fatalf("log file missing redaction marker: %s", content)
	}
}
