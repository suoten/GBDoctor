package sip

// 独立抓包嗅探器（capture 模式核心）。
//
// 与 DeviceSideRole 内嵌捕获不同，Sniffer 是纯监听器：
// 不参与协议交互、不回任何报文，仅被动接收并分类记录，
// 因此可以在不影响现网业务的情况下旁路观察 SIP 信令与 RTP 媒体流。
//
// 用途：现场排查时先挂一个 capture 观察设备/平台的真实行为，
// 再决定用 sipsim/check 还是直接把 pcap 给厂商分析。

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// SIP 方法列表（用于识别 SIP 报文首行）。
var sipMethods = []string{
	"REGISTER", "INVITE", "ACK", "BYE", "CANCEL", "OPTIONS",
	"INFO", "MESSAGE", "NOTIFY", "SUBSCRIBE", "REFER", "PRACK", "UPDATE",
}

// IsSIPMessage 判断原始载荷是否为 SIP 报文：
// 请求行以已知方法开头，或响应行以 "SIP/2.0" 开头。
func IsSIPMessage(raw []byte) bool {
	if len(raw) < 12 {
		return false
	}
	line := raw
	if i := indexByteSlice(raw, '\r'); i > 0 {
		line = raw[:i]
	} else if i := indexByteSlice(raw, '\n'); i > 0 {
		line = raw[:i]
	}
	first := string(line)
	for _, m := range sipMethods {
		if strings.HasPrefix(first, m+" ") {
			return true
		}
	}
	return strings.HasPrefix(first, "SIP/2.0 ")
}

func indexByteSlice(b []byte, c byte) int {
	for i, v := range b {
		if v == c {
			return i
		}
	}
	return -1
}

// IsRTPPacket 判断原始载荷是否为 RTP 包（RFC 3550 固定头）：
// version=2、payload type 合法（静态 0-34 或动态 96-127）、排除 RTCP（PT 192-223）。
func IsRTPPacket(raw []byte) bool {
	if len(raw) < 12 {
		return false
	}
	v := raw[0] >> 6
	if v != 2 {
		return false
	}
	pt := raw[1] & 0x7F
	if pt >= 72 && pt <= 76 { // RTCP SR/RR/SDES/BYE
		return false
	}
	if pt < 35 && pt != 0 && (pt < 96 || pt > 127) && pt > 34 {
		return false
	}
	return pt <= 34 || (pt >= 96 && pt <= 127)
}

// SnifferSummary 嗅探会话的实时统计。
type SnifferSummary struct {
	StartedAt  time.Time
	StoppedAt  time.Time
	UDPPackets uint64
	TCPPackets uint64
	SIPCount   uint64
	RTPCount   uint64
}

// Sniffer 纯监听抓包器。
type Sniffer struct {
	mu       sync.Mutex
	packets  []CapturedPacket
	onPacket func(pkt CapturedPacket)
	summary  SnifferSummary
	running  atomic.Bool
	conns    []net.PacketConn // UDP 连接
	tcpLn    *net.TCPListener // TCP 监听（可选）
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

// NewSniffer 创建嗅探器。onPacket 可为 nil（仅记录不回调）。
func NewSniffer(onPacket func(pkt CapturedPacket)) *Sniffer {
	return &Sniffer{onPacket: onPacket, stopCh: make(chan struct{})}
}

// StartUDP 开始在 addr（如 "0.0.0.0:5060"）监听 UDP。
func (s *Sniffer) StartUDP(addr string) error {
	conn, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.conns = append(s.conns, conn)
	if s.summary.StartedAt.IsZero() {
		s.summary.StartedAt = time.Now()
	}
	s.mu.Unlock()
	s.running.Store(true)
	s.wg.Add(1)
	go s.readLoop(conn, "UDP")
	return nil
}

// StartTCP 开始在 addr 监听 TCP（SIP over TCP 被动接收）。
func (s *Sniffer) StartTCP(addr string) error {
	tcpAddr, err := net.ResolveTCPAddr("tcp", addr)
	if err != nil {
		return err
	}
	ln, err := net.ListenTCP("tcp", tcpAddr)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.tcpLn = ln
	s.mu.Unlock()
	s.wg.Add(1)
	go s.acceptLoop(ln)
	return nil
}

// Stop 停止嗅探并关闭所有连接。
func (s *Sniffer) Stop() {
	if !s.running.CompareAndSwap(true, false) {
		return
	}
	close(s.stopCh)
	s.mu.Lock()
	for _, c := range s.conns {
		c.Close()
	}
	if s.tcpLn != nil {
		s.tcpLn.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	s.mu.Lock()
	s.summary.StoppedAt = time.Now()
	s.mu.Unlock()
}

// Packets 返回捕获的所有报文副本。
func (s *Sniffer) Packets() []CapturedPacket {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]CapturedPacket, len(s.packets))
	copy(out, s.packets)
	return out
}

// Summary 返回统计摘要。
func (s *Sniffer) Summary() SnifferSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.summary
}

// record 分类记录一个报文。
func (s *Sniffer) record(proto, src, dst string, raw []byte) {
	pkt := CapturedPacket{
		TS:        time.Now(),
		Direction: "in",
		Src:       src,
		Dst:       dst,
		Proto:     proto,
		Raw:       append([]byte(nil), raw...),
	}
	s.mu.Lock()
	s.packets = append(s.packets, pkt)
	if proto == "UDP" {
		s.summary.UDPPackets++
	} else {
		s.summary.TCPPackets++
	}
	if IsSIPMessage(raw) {
		s.summary.SIPCount++
	} else if IsRTPPacket(raw) {
		s.summary.RTPCount++
	}
	s.mu.Unlock()
	if s.onPacket != nil {
		s.onPacket(pkt)
	}
}

func (s *Sniffer) readLoop(conn net.PacketConn, proto string) {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, src, err := conn.ReadFrom(buf)
		if err != nil {
			select {
			case <-s.stopCh:
				return
			default:
			}
			if s.running.Load() {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			return
		}
		select {
		case <-s.stopCh:
			return
		default:
		}
		s.record(proto, src.String(), conn.LocalAddr().String(), buf[:n])
	}
}

func (s *Sniffer) acceptLoop(ln *net.TCPListener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-s.stopCh:
				return
			default:
			}
			if s.running.Load() {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			return
		}
		s.wg.Add(1)
		go s.tcpReadLoop(conn.(*net.TCPConn))
	}
}

// tcpReadLoop 被动接收 SIP over TCP 报文（Content-Length 分帧）。
func (s *Sniffer) tcpReadLoop(conn *net.TCPConn) {
	defer s.wg.Done()
	defer conn.Close()
	src := conn.RemoteAddr().String()
	dst := conn.LocalAddr().String()
	var pending []byte
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			pending = append(pending, buf[:n]...)
			// 提取完整 SIP 报文（头 + Content-Length 指定的体）
			for {
				msg, rest, ok := extractTCPSIP(pending)
				if !ok {
					break
				}
				s.record("TCP", src, dst, msg)
				pending = rest
			}
			if len(pending) > 8<<20 { // 防异常流撑爆内存
				return
			}
		}
		if err != nil {
			return
		}
		select {
		case <-s.stopCh:
			return
		default:
		}
	}
}

// extractTCPSIP 从 TCP 字节流中提取一条完整 SIP 报文。
func extractTCPSIP(data []byte) (msg, rest []byte, ok bool) {
	// 找 \r\n\r\n（头结束）
	hdrEnd := -1
	for i := 0; i+3 < len(data); i++ {
		if data[i] == '\r' && data[i+1] == '\n' && data[i+2] == '\r' && data[i+3] == '\n' {
			hdrEnd = i
			break
		}
	}
	if hdrEnd < 0 {
		return nil, data, false
	}
	headers := string(data[:hdrEnd])
	bodyStart := hdrEnd + 4
	contentLen := 0
	for _, line := range strings.Split(headers, "\r\n") {
		if strings.HasPrefix(strings.ToLower(line), "content-length:") {
			fmt.Sscanf(strings.TrimSpace(line[15:]), "%d", &contentLen)
			break
		}
	}
	total := bodyStart + contentLen
	if len(data) < total {
		return nil, data, false
	}
	return data[:total], data[total:], true
}

// RTPSummary 从 RTP 包列表提取的媒体流摘要（按 SSRC 聚合）。
type RTPSummary struct {
	SSRC      uint32
	PT        byte
	Packets   int
	FirstTS   uint32
	LastTS    uint32
	FirstSeq  uint16
	LastSeq   uint16
	Drops     int // 序号跳变（丢包估算）
}

// SummarizeRTP 按 SSRC 聚合 RTP 包并估算丢包。
func SummarizeRTP(packets []CapturedPacket) []RTPSummary {
	type key struct {
		ssrc uint32
		src  string
	}
	byKey := map[key]*RTPSummary{}
	var order []key
	for _, pkt := range packets {
		if len(pkt.Raw) < 12 || !IsRTPPacket(pkt.Raw) {
			continue
		}
		ssrc := binary.BigEndian.Uint32(pkt.Raw[8:12])
		seq := binary.BigEndian.Uint16(pkt.Raw[2:4])
		ts := binary.BigEndian.Uint32(pkt.Raw[4:8])
		k := key{ssrc, pkt.Src}
		sum, exists := byKey[k]
		if !exists {
			sum = &RTPSummary{SSRC: ssrc, PT: pkt.Raw[1] & 0x7F, FirstTS: ts, FirstSeq: seq}
			byKey[k] = sum
			order = append(order, k)
		}
		sum.Packets++
		sum.LastTS = ts
		sum.LastSeq = seq
	}
	out := make([]RTPSummary, 0, len(order))
	for _, k := range order {
		s := byKey[k]
		// 环回丢包估算（int16 环形距离）
		dist := int(s.LastSeq) - int(s.FirstSeq)
		if dist < 0 {
			dist += 65536
		}
		if dist+1 > s.Packets {
			s.Drops = dist + 1 - s.Packets
		}
		out = append(out, *s)
	}
	return out
}
