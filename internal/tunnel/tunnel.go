package tunnel

import (
	"fmt"
	"sync"

	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"

	"ssrok/internal/constants"
	"ssrok/internal/dashboard"
	"ssrok/internal/logger"
)

type Tunnel struct {
	UUID             string
	WSConn           *websocket.Conn
	Session          *yamux.Session
	LocalPort        int
	UseTLS           bool
	mu               sync.RWMutex
	isClosed         bool
	log              *logger.Logger
	localAddr        string
	cbMu             sync.RWMutex
	LogCallback      func(string)
	SecurityCallback func(string)
	dashboard        *dashboard.Dashboard
	E2EE             bool

	pendingLogs chan string

	// Stats
	BytesIn     int64 // atomic
	BytesOut    int64 // atomic
	TotalReqs   int64 // atomic
	ActiveConns int64 // atomic
	Blocked     int64 // atomic
	RateLimited int64 // atomic
}

// NewTunnel creates a new tunnel instance
func NewTunnel(uuid string, wsConn *websocket.Conn, localPort int, useTLS bool, e2ee bool) *Tunnel {
	return &Tunnel{
		UUID:        uuid,
		WSConn:      wsConn,
		LocalPort:   localPort,
		UseTLS:      useTLS,
		E2EE:        e2ee,
		localAddr:   fmt.Sprintf("localhost:%d", localPort),
		pendingLogs: make(chan string, constants.PendingLogBufferSize),
	}
}

// Logger returns the tunnel logger
func (t *Tunnel) Logger() *logger.Logger {
	return t.log
}

// SetDashboard attaches a dashboard to the tunnel
func (t *Tunnel) SetDashboard(d *dashboard.Dashboard) {
	t.cbMu.Lock()
	t.dashboard = d
	t.cbMu.Unlock()
}

func (t *Tunnel) currentDashboard() *dashboard.Dashboard {
	t.cbMu.RLock()
	d := t.dashboard
	t.cbMu.RUnlock()
	return d
}

// SetLogCallback updates the log callback under lock.
func (t *Tunnel) SetLogCallback(fn func(string)) {
	t.cbMu.Lock()
	t.LogCallback = fn
	t.cbMu.Unlock()
}

// SetSecurityCallback updates the security callback under lock.
func (t *Tunnel) SetSecurityCallback(fn func(string)) {
	t.cbMu.Lock()
	t.SecurityCallback = fn
	t.cbMu.Unlock()
}

func (t *Tunnel) logCallback() func(string) {
	t.cbMu.RLock()
	fn := t.LogCallback
	t.cbMu.RUnlock()
	return fn
}

func (t *Tunnel) securityCallback() func(string) {
	t.cbMu.RLock()
	fn := t.SecurityCallback
	t.cbMu.RUnlock()
	return fn
}

func (t *Tunnel) closed() bool {
	t.mu.RLock()
	closed := t.isClosed
	t.mu.RUnlock()
	return closed
}

// GetLogPath returns the path to the tunnel log file
func (t *Tunnel) GetLogPath() string {
	if t.log != nil {
		return t.log.GetLogPath()
	}
	return ""
}

// Close gracefully shuts down the tunnel and its connections
func (t *Tunnel) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.isClosed {
		return nil
	}

	t.isClosed = true

	if t.log != nil {
		t.log.LogEvent("Tunnel closing", t.LocalPort)
	}

	if t.Session != nil {
		t.Session.Close()
	}

	if t.WSConn != nil {
		t.WSConn.Close()
	}

	if t.log != nil {
		t.log.LogEvent("Tunnel closed", t.LocalPort)
		t.log.Close()
	}

	return nil
}
