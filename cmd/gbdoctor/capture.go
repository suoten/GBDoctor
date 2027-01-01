package main

// gbdoctor capture —— 独立抓包模式。
//
// 纯监听模式捕获 SIP/RTP 报文，不参与协议交互、不回任何报文，
// 可在不影响现网业务的情况下旁路观察设备/平台的真实行为。
// 适用于：现场排查"接不上"问题前先看真实流量；抓包给厂商/售后分析。

import (
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"gbdoctor/internal/sip"
)

func cmdCapture(args []string) {
	fs := flag.NewFlagSet("capture", flag.ExitOnError)
	host := fs.String("host", "0.0.0.0", "监听地址")
	port := fs.Int("port", 5060, "SIP UDP 端口")
	tcpPort := fs.Int("tcp-port", 0, "同时监听 SIP over TCP 的端口（0 = 不监听）")
	duration := fs.Duration("duration", 0, "抓包时长（如 60s/5m；0 = 一直抓到 Ctrl+C）")
	output := fs.String("o", "", "pcap 输出文件（默认 capture-<时间戳>.pcap）")
	quiet := fs.Bool("q", false, "安静模式（不实时打印每条报文）")
	_ = fs.Parse(args)

	outFile := *output
	if outFile == "" {
		outFile = fmt.Sprintf("capture-%s.pcap", time.Now().Format("20060102-150405"))
	}

	fmt.Printf("GBDoctor 独立抓包 %s\n", version)
	fmt.Printf("  监听: %s:%d (UDP)", *host, *port)
	if *tcpPort > 0 {
		fmt.Printf(" + %d (TCP)", *tcpPort)
	}
	fmt.Println()
	fmt.Println("  模式: 纯监听（不回任何报文，不影响现网）")
	fmt.Printf("  输出: %s\n", outFile)
	if *duration > 0 {
		fmt.Printf("  时长: %s\n", *duration)
	} else {
		fmt.Println("  时长: Ctrl+C 停止")
	}
	fmt.Println(strings.Repeat("-", 60))

	sniffer := sip.NewSniffer(func(pkt sip.CapturedPacket) {
		if *quiet {
			return
		}
		fmt.Printf("[%s] %s %s → %s %s\n",
			pkt.TS.Format("15:04:05.000"),
			shortProto(pkt.Proto),
			pkt.Src, pkt.Dst,
			summarizePayload(pkt.Raw))
	})

	if err := sniffer.StartUDP(fmt.Sprintf("%s:%d", *host, *port)); err != nil {
		fmt.Fprintf(os.Stderr, "❌ UDP 监听失败: %v（端口被占用？需要管理员权限？）\n", err)
		os.Exit(1)
	}
	if *tcpPort > 0 {
		if err := sniffer.StartTCP(fmt.Sprintf("%s:%d", *host, *tcpPort)); err != nil {
			fmt.Fprintf(os.Stderr, "⚠️ TCP 监听失败: %v（仅继续 UDP 抓包）\n", err)
		}
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)

	var durCh <-chan time.Time
	if *duration > 0 {
		timer := time.NewTimer(*duration)
		defer timer.Stop()
		durCh = timer.C
	}

	select {
	case <-sig:
		fmt.Println("\n停止抓包…")
	case <-durCh:
		fmt.Println("\n抓包时长已到…")
	}
	sniffer.Stop()

	// 输出统计摘要
	sum := sniffer.Summary()
	pkts := sniffer.Packets()
	fmt.Println(strings.Repeat("-", 60))
	fmt.Printf("共捕获 %d 个报文 (SIP 信令 %d, RTP 媒体 %d)\n", len(pkts), sum.SIPCount, sum.RTPCount)

	// RTP 流摘要（按 SSRC 聚合 + 丢包估算）
	if rtsp := sip.SummarizeRTP(pkts); len(rtsp) > 0 {
		fmt.Println("\nRTP 流摘要:")
		for _, r := range rtsp {
			fmt.Printf("  SSRC=%08X PT=%d 包=%d 丢包≈%d\n", r.SSRC, r.PT, r.Packets, r.Drops)
		}
	}

	// 写 pcap
	pcapBytes := sip.WritePcapFromCaptured(pkts)
	if err := os.WriteFile(outFile, pcapBytes, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "❌ pcap 写入失败: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("✅ pcap 已保存: %s（可用 Wireshark 直接打开）\n", outFile)

	// 若捕获了 SIP 报文，附离线分析结论
	if sipPkts := filterSIPPkts(pkts); len(sipPkts) > 0 {
		result := sip.AnalyzePcap(toPcapPkts(sipPkts), outFile)
		if len(result.Facts) > 0 {
			fmt.Println("\nSIP 分析要点:")
			for _, fact := range result.Facts {
				fmt.Printf("  %s\n", fact)
			}
		}
		if len(result.Issues) > 0 {
			fmt.Printf("\n发现问题 %d 个:\n", len(result.Issues))
			for _, iss := range result.Issues {
				fmt.Printf("  [%s] %s\n", iss.Severity, iss.Title)
			}
		}
	}
}

func shortProto(p string) string {
	if strings.EqualFold(p, "TCP") {
		return "TCP"
	}
	return "UDP"
}

// summarizePayload 报文载荷的一行摘要（SIP 首行或 RTP 标记）。
func summarizePayload(raw []byte) string {
	if sip.IsSIPMessage(raw) {
		line := string(raw)
		if i := strings.IndexByte(line, '\r'); i > 0 {
			line = line[:i]
		}
		if len(line) > 72 {
			line = line[:72] + "…"
		}
		return line
	}
	if sip.IsRTPPacket(raw) && len(raw) >= 12 {
		ssrc := uint32(raw[8])<<24 | uint32(raw[9])<<16 | uint32(raw[10])<<8 | uint32(raw[11])
		seq := uint16(raw[2])<<8 | uint16(raw[3])
		return fmt.Sprintf("RTP PT=%d seq=%d ssrc=%08X len=%d", raw[1]&0x7F, seq, ssrc, len(raw))
	}
	return fmt.Sprintf("未知载荷 len=%d", len(raw))
}

func filterSIPPkts(pkts []sip.CapturedPacket) []sip.CapturedPacket {
	out := pkts[:0:0]
	for _, p := range pkts {
		if sip.IsSIPMessage(p.Raw) {
			out = append(out, p)
		}
	}
	return out
}

// toPcapPkts 将捕获报文转换为离线分析所需的 PcapPacket。
func toPcapPkts(pkts []sip.CapturedPacket) []sip.PcapPacket {
	out := make([]sip.PcapPacket, 0, len(pkts))
	for _, p := range pkts {
		srcIP, srcPort := splitHostPort(p.Src)
		dstIP, dstPort := splitHostPort(p.Dst)
		out = append(out, sip.PcapPacket{
			Timestamp: p.TS,
			SrcIP:     srcIP,
			DstIP:     dstIP,
			SrcPort:   srcPort,
			DstPort:   dstPort,
			Protocol:  strings.ToUpper(p.Proto),
			Raw:       p.Raw,
		})
	}
	return out
}

func splitHostPort(addr string) (string, int) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr, 0
	}
	p := 0
	fmt.Sscanf(port, "%d", &p)
	return host, p
}
