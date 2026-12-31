package web

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"gbdoctor/internal/diag"
)

// WSMessage 为 WebSocket 推送消息。
type WSMessage struct {
	Type    string      `json:"type"`    // log | stage | progress | done | error | status
	Time    string      `json:"time"`    // 时间戳
	Stage   string      `json:"stage"`   // 环节名（type=stage 时）
	Payload interface{} `json:"payload"` // 消息内容
}

// Hub 管理所有 WebSocket 连接，支持广播消息。
type Hub struct {
	mu      sync.Mutex
	clients map[*wsClient]bool
}

type wsClient struct {
	conn *websocketConn
	send chan []byte
	hub  *Hub
}

// websocketConn 抽象底层连接（兼容 gorilla/websocket 或 nhooyr/websocket）
// 这里使用最小化接口，实际由 upgrader 创建。
type websocketConn struct {
	w   http.ResponseWriter
	r   *http.Request
	f   http.Flusher
	ch  chan []byte
	end chan struct{}
}

// NewHub 创建 WebSocket 广播中心。
func NewHub() *Hub {
	return &Hub{
		clients: make(map[*wsClient]bool),
	}
}

// Broadcast 向所有连接广播消息。
func (h *Hub) Broadcast(msg WSMessage) {
	data, _ := json.Marshal(msg)
	h.mu.Lock()
	for client := range h.clients {
		select {
		case client.send <- data:
		default:
			// 客户端缓冲满，跳过
		}
	}
	h.mu.Unlock()
}

// BroadcastLog 广播日志消息。
func (h *Hub) BroadcastLog(level, text string) {
	h.Broadcast(WSMessage{
		Type:    "log",
		Time:    time.Now().Format("15:04:05"),
		Payload: map[string]string{"level": level, "text": text},
	})
}

// BroadcastStage 广播环节完成消息。
func (h *Hub) BroadcastStage(stage diag.StageResult) {
	status := "skipped"
	if !stage.Skipped && stage.Passed {
		status = "pass"
	} else if !stage.Skipped && !stage.Passed {
		status = "fail"
	}
	h.Broadcast(WSMessage{
		Type:  "stage",
		Time:  time.Now().Format("15:04:05"),
		Stage: string(stage.Stage),
		Payload: map[string]interface{}{
			"status":   status,
			"stage":    string(stage.Stage),
			"facts":    stage.Facts,
			"duration": diag.FormatDuration(stage.Duration),
			"issues":   stage.Issues,
		},
	})
}

// BroadcastDone 广播体检完成消息。
func (h *Hub) BroadcastDone(score int, passed bool, reportID string, issueCount int) {
	h.Broadcast(WSMessage{
		Type: "done",
		Time: time.Now().Format("15:04:05"),
		Payload: map[string]interface{}{
			"score":     score,
			"passed":    passed,
			"report_id": reportID,
			"issues":    issueCount,
		},
	})
}

// BroadcastStatus 广播状态变更。
func (h *Hub) BroadcastStatus(status string, detail interface{}) {
	h.Broadcast(WSMessage{
		Type:    "status",
		Time:    time.Now().Format("15:04:05"),
		Payload: map[string]interface{}{"status": status, "detail": detail},
	})
}

// BroadcastError 广播错误消息。
func (h *Hub) BroadcastError(text string) {
	h.Broadcast(WSMessage{
		Type:    "error",
		Time:    time.Now().Format("15:04:05"),
		Payload: map[string]string{"text": text},
	})
}

// register 注册客户端。
func (h *Hub) register(client *wsClient) {
	h.mu.Lock()
	h.clients[client] = true
	h.mu.Unlock()
}

// unregister 注销客户端。
func (h *Hub) unregister(client *wsClient) {
	h.mu.Lock()
	delete(h.clients, client)
	h.mu.Unlock()
	close(client.send)
}

// ServeWS 处理 WebSocket 升级请求。
// 使用原生 HTTP 实现，不依赖第三方库。
// 安全（SEC-03）：校验 Origin 与 Host 同源，阻断跨站 WebSocket 劫持（CSWSH）。
// 协议完善（ARCH-04）：Upgrade 头大小写不敏感；正确响应 Ping/Pong 与 Close
// 帧，经过反向代理/长时等待时不再被中间件静默断开。
func (h *Hub) ServeWS(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "not a websocket request", http.StatusBadRequest)
		return
	}

	// Origin 同源校验：浏览器发起的 WS 请求必然携带 Origin；
	// 非同源（跨站页面尝试连接本工具）直接拒绝
	if origin := r.Header.Get("Origin"); origin != "" {
		oHost := hostFromOrigin(origin)
		if oHost != "" && !strings.EqualFold(oHost, r.Host) {
			http.Error(w, "cross-origin websocket connection rejected", http.StatusForbidden)
			return
		}
	}

	// 执行 WebSocket 握手（原生实现）
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		http.Error(w, "missing Sec-WebSocket-Key", http.StatusBadRequest)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "websocket requires hijackable connection", http.StatusInternalServerError)
		return
	}

	conn, rw, err := hijacker.Hijack()
	if err != nil {
		http.Error(w, "hijack failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	defer conn.Close()

	// 发送握手响应
	acceptKey := computeAcceptKey(key)
	rw.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	rw.WriteString("Upgrade: websocket\r\n")
	rw.WriteString("Connection: Upgrade\r\n")
	rw.WriteString("Sec-WebSocket-Accept: " + acceptKey + "\r\n")
	rw.WriteString("\r\n")
	rw.Flush()

	client := &wsClient{
		conn: &websocketConn{ch: make(chan []byte, 256), end: make(chan struct{})},
		send: make(chan []byte, 256),
		hub:  h,
	}
	h.register(client)
	defer h.unregister(client)

	// 读取循环：解析客户端控制帧（Ping→Pong，Close→Close 并断开）
	go func() {
		defer func() {
			close(client.conn.end)
		}()
		buf := make([]byte, 4096)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(24 * time.Hour))
			opcode, payload, err := readWSFrame(rw.Reader)
			if err != nil {
				return
			}
			switch opcode {
			case 0x8: // Close：回 Close 帧并结束
				_ = writeWSControlFrame(conn, 0x8, payload)
				return
			case 0x9: // Ping：必须回 Pong（保持代理/中间件不断开）
				_ = writeWSControlFrame(conn, 0xA, payload)
			case 0xA: // Pong：忽略
			default: // 数据帧：本工具不接受客户端消息
			}
			_ = buf
		}
	}()

	// 写入循环
	for {
		select {
		case msg, ok := <-client.send:
			if !ok {
				return
			}
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := writeWSFrame(conn, msg); err != nil {
				return
			}
		case <-client.conn.end:
			return
		}
	}
}

// readWSFrame 从流中读取一个客户端 WebSocket 帧（客户端→服务端帧必然掩码）。
// 返回 opcode 与解掩码后的 payload。
func readWSFrame(br *bufio.Reader) (byte, []byte, error) {
	// 基础帧头 2 字节
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return 0, nil, err
	}
	opcode := hdr[0] & 0x0F
	masked := hdr[1]&0x80 != 0
	length := int(hdr[1] & 0x7F)

	switch length {
	case 126:
		ext := make([]byte, 2)
		if _, err := io.ReadFull(br, ext); err != nil {
			return 0, nil, err
		}
		length = int(binary.BigEndian.Uint16(ext))
	case 127:
		ext := make([]byte, 8)
		if _, err := io.ReadFull(br, ext); err != nil {
			return 0, nil, err
		}
		length = int(binary.BigEndian.Uint64(ext))
	}

	// 防御：超大帧直接拒绝
	const maxFrameSize = 1 << 20
	if length > maxFrameSize {
		return 0, nil, errors.New("websocket frame too large")
	}

	var maskKey []byte
	if masked {
		maskKey = make([]byte, 4)
		if _, err := io.ReadFull(br, maskKey); err != nil {
			return 0, nil, err
		}
	}

	payload := make([]byte, length)
	if _, err := io.ReadFull(br, payload); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= maskKey[i%4]
		}
	}
	return opcode, payload, nil
}
