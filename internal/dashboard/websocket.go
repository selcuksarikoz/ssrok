package dashboard

import (
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"ssrok/internal/constants"
	"ssrok/internal/types"

	"github.com/gorilla/websocket"
)

type eventKind int

const (
	eventLog eventKind = iota
	eventSecurity
)

type dashboardEvent struct {
	kind     eventKind
	logEntry types.HTTPLog
	security types.SecurityEvent
}

func (e dashboardEvent) payload() ([]byte, error) {
	if e.kind == eventSecurity {
		return json.Marshal(map[string]interface{}{
			"type": "security",
			"data": e.security,
		})
	}
	return json.Marshal(e.logEntry)
}

type wsClient struct {
	conn *websocket.Conn
	mu   sync.Mutex
}

func (c *wsClient) write(data []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.conn.SetWriteDeadline(time.Now().Add(constants.DashboardWriteTimeout)); err != nil {
		return err
	}
	return c.conn.WriteMessage(websocket.TextMessage, data)
}

func (c *wsClient) close() error {
	return c.conn.Close()
}

func (d *Dashboard) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	upgrader := websocket.Upgrader{
		CheckOrigin:       func(req *http.Request) bool { return d.validOrigin(req) },
		ReadBufferSize:    constants.DashboardWSReadBuffer,
		WriteBufferSize:   constants.DashboardWSWriteBuffer,
		EnableCompression: constants.WSCompression,
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	client := &wsClient{conn: conn}
	d.clientsMu.Lock()
	d.clients[client] = struct{}{}
	d.clientsMu.Unlock()
	defer d.removeClient(client)

	d.mu.RLock()
	logs := make([]types.HTTPLog, len(d.logs))
	copy(logs, d.logs)
	d.mu.RUnlock()

	for _, logEntry := range logs {
		data, err := json.Marshal(logEntry)
		if err != nil {
			continue
		}
		if err := client.write(data); err != nil {
			return
		}
	}

	for {
		if _, _, err := conn.ReadMessage(); err != nil {
			return
		}
	}
}

func (d *Dashboard) broadcast(data []byte) {
	d.clientsMu.RLock()
	clients := make([]*wsClient, 0, len(d.clients))
	for client := range d.clients {
		clients = append(clients, client)
	}
	d.clientsMu.RUnlock()

	for _, client := range clients {
		if err := client.write(data); err != nil {
			d.removeClient(client)
		}
	}
}

func (d *Dashboard) removeClient(client *wsClient) {
	d.clientsMu.Lock()
	_, ok := d.clients[client]
	if ok {
		delete(d.clients, client)
	}
	d.clientsMu.Unlock()
	if ok {
		_ = client.close()
	}
}

func (d *Dashboard) closeAllClients() {
	d.clientsMu.Lock()
	clients := make([]*wsClient, 0, len(d.clients))
	for client := range d.clients {
		delete(d.clients, client)
		clients = append(clients, client)
	}
	d.clientsMu.Unlock()
	for _, client := range clients {
		_ = client.close()
	}
}

func (d *Dashboard) startWorkerLocked() {
	if d.started || d.stopped {
		return
	}
	d.started = true
	d.workerWG.Add(1)
	go d.runWorker()
}

func (d *Dashboard) runWorker() {
	defer d.workerWG.Done()
	for {
		select {
		case <-d.stopCh:
			return
		default:
		}
		select {
		case <-d.stopCh:
			return
		case event := <-d.events:
			data, err := event.payload()
			if err != nil {
				continue
			}
			d.broadcast(data)
		}
	}
}

func (d *Dashboard) enqueueEvent(event dashboardEvent) {
	select {
	case <-d.stopCh:
		return
	default:
	}
	select {
	case d.events <- event:
	default:
	}
}

func (d *Dashboard) stopWorker() {
	d.stopOnce.Do(func() {
		d.mu.Lock()
		d.stopped = true
		close(d.stopCh)
		started := d.started
		d.mu.Unlock()
		if started {
			d.workerWG.Wait()
		}
	})
}
