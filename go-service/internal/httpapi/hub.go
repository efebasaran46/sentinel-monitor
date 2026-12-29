package httpapi

import (
	"log"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const (
	webSocketQueueSize = 32
	webSocketWriteWait = 10 * time.Second
	webSocketPongWait  = 60 * time.Second
	webSocketPingEvery = 45 * time.Second
)

type webSocketClient struct {
	conn      *websocket.Conn
	send      chan []byte
	done      chan struct{}
	once      sync.Once
	validate  func() bool
	onMessage func([]byte)
}

func (c *webSocketClient) close() {
	c.once.Do(func() {
		close(c.done)
		_ = c.conn.Close()
	})
}

type hub struct {
	mu      sync.Mutex
	clients map[*webSocketClient]struct{}
	closed  bool
	logger  *log.Logger
}

func newHub(logger *log.Logger) *hub {
	return &hub{
		clients: make(map[*webSocketClient]struct{}),
		logger:  logger,
	}
}

func (h *hub) register(conn *websocket.Conn) *webSocketClient {
	client := &webSocketClient{
		conn: conn,
		send: make(chan []byte, webSocketQueueSize),
		done: make(chan struct{}),
	}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		client.close()
		return nil
	}
	h.clients[client] = struct{}{}
	h.mu.Unlock()
	return client
}

func (h *hub) unregister(client *webSocketClient) {
	h.mu.Lock()
	delete(h.clients, client)
	h.mu.Unlock()
	client.close()
}

func (h *hub) broadcast(payload []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for client := range h.clients {
		select {
		case client.send <- payload:
		default:
			delete(h.clients, client)
			client.close()
			if h.logger != nil {
				h.logger.Printf("websocket client disconnected: outbound queue is full")
			}
		}
	}
}

func (h *hub) close() {
	h.mu.Lock()
	h.closed = true
	for client := range h.clients {
		delete(h.clients, client)
		client.close()
	}
	h.mu.Unlock()
}

func (h *hub) writePump(client *webSocketClient) {
	ticker := time.NewTicker(webSocketPingEvery)
	defer ticker.Stop()
	defer h.unregister(client)

	for {
		select {
		case payload := <-client.send:
			_ = client.conn.SetWriteDeadline(time.Now().Add(webSocketWriteWait))
			if err := client.conn.WriteMessage(websocket.TextMessage, payload); err != nil {
				return
			}
		case <-ticker.C:
			_ = client.conn.SetWriteDeadline(time.Now().Add(webSocketWriteWait))
			if err := client.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		case <-client.done:
			return
		}
	}
}

func (h *hub) readPump(client *webSocketClient) {
	defer h.unregister(client)
	client.conn.SetReadLimit(4096)
	_ = client.conn.SetReadDeadline(time.Now().Add(webSocketPongWait))
	client.conn.SetPongHandler(func(string) error {
		if client.validate != nil && !client.validate() {
			return websocket.ErrCloseSent
		}
		return client.conn.SetReadDeadline(time.Now().Add(webSocketPongWait))
	})
	for {
		messageType, payload, err := client.conn.ReadMessage()
		if err != nil {
			return
		}
		if client.validate != nil && !client.validate() {
			return
		}
		if messageType == websocket.TextMessage && client.onMessage != nil {
			client.onMessage(payload)
		}
	}
}
