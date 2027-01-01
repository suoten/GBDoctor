package sip

import (
	"net"
	"time"
	"strings"
	"testing"
)

func TestIsSIPMessage(t *testing.T) {
	register := "REGISTER sip:34020000002000000001@34020000002000000001 SIP/2.0\r\nVia: SIP/2.0/UDP 1.2.3.4\r\n\r\n"
	resp := "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 1.2.3.4\r\n\r\n"
	rtp := []byte{0x80, 0x60, 0x00, 0x01, 0, 0, 0, 0, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x01}
	rtcp := []byte{0x80, 0xC8, 0x00, 0x01, 0, 0, 0, 0} // PT=200 SR

	cases := []struct {
		name string
		raw  []byte
		sip  bool
		rtp  bool
	}{
		{"REGISTER 请求", []byte(register), true, false},
		{"200 响应", []byte(resp), true, false},
		{"RTP 动态 PT96", rtp, false, true},
		{"RTCP SR", rtcp, false, false},
		{"空", nil, false, false},
		{"垃圾字节", []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d}, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := IsSIPMessage(c.raw); got != c.sip {
				t.Errorf("IsSIPMessage = %v, want %v", got, c.sip)
			}
			if got := IsRTPPacket(c.raw); got != c.rtp {
				t.Errorf("IsRTPPacket = %v, want %v", got, c.rtp)
			}
		})
	}
}

func TestSnifferUDP(t *testing.T) {
	// 找空闲端口
	ln, err := listenTestUDP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.LocalAddr().String()
	ln.Close()

	s := NewSniffer(nil)
	if err := s.StartUDP(addr); err != nil {
		t.Fatal(err)
	}

	// 发一条 SIP 和一条 RTP
	conn := mustTestUDP(t)
	conn.WriteToUDP([]byte("REGISTER sip:test SIP/2.0\r\nVia: SIP/2.0/UDP x\r\n\r\n"), mustUDPAddr(t, addr))
	conn.WriteToUDP([]byte{0x80, 0x60, 0, 1, 0, 0, 0, 0, 1, 2, 3, 4, 0xaa}, mustUDPAddr(t, addr))

	deadline := 50
	for i := 0; i < deadline; i++ {
		if s.Summary().SIPCount >= 1 && s.Summary().RTPCount >= 1 {
			break
		}
		sleepTest(20)
	}
	s.Stop()

	pkts := s.Packets()
	if len(pkts) < 2 {
		t.Fatalf("期望至少 2 个报文，实际 %d", len(pkts))
	}
	sum := s.Summary()
	if sum.SIPCount < 1 || sum.RTPCount < 1 {
		t.Errorf("SIP=%d RTP=%d, 期望各≥1", sum.SIPCount, sum.RTPCount)
	}
	if !strings.EqualFold(pkts[0].Proto, "UDP") {
		t.Errorf("Proto = %s", pkts[0].Proto)
	}
}

func TestSummarizeRTP(t *testing.T) {
	// 3 个包，序号 100,101,103（跳过 102 → 丢 1 个）
	var pkts []CapturedPacket
	mk := func(seq uint16, ts uint32) CapturedPacket {
		raw := []byte{0x80, 0x60, byte(seq >> 8), byte(seq), byte(ts >> 24), byte(ts >> 16), byte(ts >> 8), byte(ts), 0xde, 0xad, 0xbe, 0xef, 1}
		return CapturedPacket{Src: "1.2.3.4:8000", Proto: "UDP", Raw: raw}
	}
	pkts = append(pkts, mk(100, 1000), mk(101, 1160), mk(103, 1480))
	sums := SummarizeRTP(pkts)
	if len(sums) != 1 {
		t.Fatalf("期望 1 条流，实际 %d", len(sums))
	}
	s := sums[0]
	if s.SSRC != 0xdeadbeef {
		t.Errorf("SSRC = %x", s.SSRC)
	}
	if s.PT != 96 {
		t.Errorf("PT = %d", s.PT)
	}
	if s.Drops != 1 {
		t.Errorf("Drops = %d, want 1", s.Drops)
	}
}

func TestExtractTCPSIP(t *testing.T) {
	msg := "MESSAGE sip:x SIP/2.0\r\nContent-Length: 4\r\n\r\nabcdEXTRA"
	m, rest, ok := extractTCPSIP([]byte(msg))
	if !ok {
		t.Fatal("期望提取成功")
	}
	if !strings.HasSuffix(string(m), "abcd") {
		t.Errorf("报文结尾错误: %q", string(m)[max(0, len(m)-10):])
	}
	if string(rest) != "EXTRA" {
		t.Errorf("剩余 = %q, want EXTRA", rest)
	}
}

// ---- 测试辅助（独立命名避免与其它测试文件冲突） ----

func listenTestUDP(addr string) (*net.UDPConn, error) {
	return net.ListenUDP("udp", mustUDPAddr(t0, addr))
}

var t0 *testing.T

func mustTestUDP(t *testing.T) *net.UDPConn {
	t0 = t
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func mustUDPAddr(t *testing.T, addr string) *net.UDPAddr {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	return ua
}

func sleepTest(ms int) {
	time.Sleep(time.Duration(ms) * time.Millisecond)
}
