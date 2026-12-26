package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"ssrok/internal/constants"
	"ssrok/internal/logger"
	"ssrok/internal/types"
)

type Dashboard struct {
	mu             sync.RWMutex
	logs           []types.HTTPLog
	logBytes       int
	maxLogs        int
	maxLogBytes    int
	securityEvents []types.SecurityEvent
	active         int64

	port      int
	publicURL string
	logger    *logger.Logger
	logPath   string
	token     string

	clientsMu sync.RWMutex
	clients   map[*wsClient]struct{}

	events   chan dashboardEvent
	stopCh   chan struct{}
	stopped  bool
	started  bool
	workerWG sync.WaitGroup
	stopOnce sync.Once

	tmplOnce sync.Once
	tmpl     *template.Template
	tmplErr  error

	serverMu sync.Mutex
	server   *http.Server
}

func New(port int, publicURL string, log *logger.Logger, logPath string) *Dashboard {
	return &Dashboard{
		maxLogs:        constants.DashboardMaxLogs,
		maxLogBytes:    constants.DashboardMaxRetainedSize,
		clients:        make(map[*wsClient]struct{}),
		port:           port,
		publicURL:      publicURL,
		logger:         log,
		logPath:        logPath,
		token:          generateAuthToken(),
		events:         make(chan dashboardEvent, constants.DashboardEventQueueSize),
		stopCh:         make(chan struct{}),
		securityEvents: make([]types.SecurityEvent, 0),
	}
}

func (d *Dashboard) AuthToken() string {
	return d.token
}

func (d *Dashboard) Start() error {
	mux := http.NewServeMux()
	mux.HandleFunc("/", d.handleIndex)
	mux.HandleFunc("/ws", d.requireAuth(d.handleWebSocket))
	mux.HandleFunc("/api/logs", d.requireAuth(d.handleLogs))
	mux.HandleFunc("/api/stats", d.requireAuth(d.handleStats))
	mux.HandleFunc("/api/security", d.requireAuth(d.handleSecurityEvents))
	mux.HandleFunc("/public-url", d.requireAuth(d.handlePublicURL))

	addr := net.JoinHostPort(constants.DashboardBindHost, strconv.Itoa(d.port))
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("dashboard listen on %s: %w", addr, err)
	}

	server := &http.Server{
		Addr:              addr,
		Handler:           d.securityHeaders(d.requireLocalRequest(mux)),
		ReadTimeout:       10 * time.Second,
		ReadHeaderTimeout: constants.ReadHeaderTimeout,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	d.serverMu.Lock()
	if d.server != nil {
		d.serverMu.Unlock()
		listener.Close()
		return fmt.Errorf("dashboard already started")
	}
	d.server = server
	d.serverMu.Unlock()

	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			if d.logger != nil {
				d.logger.LogEvent("dashboard server error", d.port)
			} else {
				log.Printf("Dashboard server error: %v", err)
			}
		}
	}()

	return nil
}

func (d *Dashboard) Stop() error {
	d.closeAllClients()
	d.stopWorker()

	d.serverMu.Lock()
	server := d.server
	d.server = nil
	d.serverMu.Unlock()

	if server != nil {
		ctx, cancel := context.WithTimeout(context.Background(), constants.DashboardShutdownTimeout)
		defer cancel()
		return server.Shutdown(ctx)
	}
	return nil
}

func (d *Dashboard) AddLog(logEntry types.HTTPLog) {
	logEntry = sanitizeLogEntry(logEntry)
	size := estimateLogBytes(logEntry)

	d.mu.Lock()
	d.logs = append(d.logs, logEntry)
	d.logBytes += size
	d.evictLogsLocked()
	d.startWorkerLocked()
	stopped := d.stopped
	d.mu.Unlock()

	if !stopped {
		d.enqueueEvent(dashboardEvent{kind: eventLog, logEntry: logEntry})
	}
}

func (d *Dashboard) evictLogsLocked() {
	for len(d.logs) > d.maxLogs || (d.maxLogBytes > 0 && d.logBytes > d.maxLogBytes && len(d.logs) > 0) {
		d.logBytes -= estimateLogBytes(d.logs[0])
		d.logs = d.logs[1:]
	}
	if d.logBytes < 0 {
		d.logBytes = 0
	}
}

func (d *Dashboard) AddSecurityEvent(event types.SecurityEvent) {
	d.mu.Lock()
	d.securityEvents = append(d.securityEvents, event)
	if len(d.securityEvents) > d.maxLogs {
		d.securityEvents = d.securityEvents[len(d.securityEvents)-d.maxLogs:]
	}
	d.startWorkerLocked()
	stopped := d.stopped
	d.mu.Unlock()

	if !stopped {
		d.enqueueEvent(dashboardEvent{kind: eventSecurity, security: event})
	}
}

func (d *Dashboard) handleLogs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	d.mu.RLock()
	logs := make([]types.HTTPLog, len(d.logs))
	copy(logs, d.logs)
	d.mu.RUnlock()
	json.NewEncoder(w).Encode(logs)
}

func (d *Dashboard) handleStats(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	d.mu.RLock()
	totalRequests := len(d.logs)
	d.mu.RUnlock()

	d.clientsMu.RLock()
	clientsCount := len(d.clients)
	d.clientsMu.RUnlock()

	activeVal := atomic.LoadInt64(&d.active)

	stats := map[string]interface{}{
		"total_requests":    totalRequests,
		"active_requests":   activeVal,
		"dashboard_clients": clientsCount,
		"public_url":        d.publicURL,
		"log_path":          d.logPath,
	}
	json.NewEncoder(w).Encode(stats)
}

func (d *Dashboard) IncActive() {
	atomic.AddInt64(&d.active, 1)
}

func (d *Dashboard) DecActive() {
	atomic.AddInt64(&d.active, -1)
}

func (d *Dashboard) handlePublicURL(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"public_url": d.publicURL,
	})
}

func (d *Dashboard) handleSecurityEvents(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	d.mu.RLock()
	events := make([]types.SecurityEvent, len(d.securityEvents))
	copy(events, d.securityEvents)
	d.mu.RUnlock()
	json.NewEncoder(w).Encode(events)
}

func (d *Dashboard) GetLogPath() string {
	return d.logPath
}

func (d *Dashboard) GetURL() string {
	return fmt.Sprintf("http://%s:%d", constants.DashboardHost, d.port)
}
