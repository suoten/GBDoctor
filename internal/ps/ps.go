// Package ps 解析 GB28181 媒体流中的 MPEG-PS（ISO/IEC 13818-1 Program Stream）
// 封装：从 RTP 载荷中提取流类型（H.264/H.265/MPEG-2/G.711 等）与视频关键帧
// 信息，支撑"INVITE 成功、有 RTP 包，但画面黑屏/花屏/卡顿"类问题的定位。
//
// 设计说明：国标 PS over RTP 通常一个视频帧分片在多个 RTP 包中，I 帧的
// picture header 可能跨包。本实现按"分片内可完整识别的字节特征"检测
// （PSM 流类型表、AnnexB NAL 起始码、MPEG-2 picture 头），对首分片命中率
// 高；跨包帧头会漏检（宁可漏报不误报）。
package ps

import (
	"bytes"
	"sync"
)

// 常见 stream_type 值（PSM elementary_stream_map 声明）
const (
	streamTypeH264    = 0x1B // ITU-T H.264 (AVC)
	streamTypeH265    = 0x24 // ITU-T H.265 (HEVC)
	streamTypeMPEG2   = 0x02 // MPEG-2 video
	streamTypeMPEG4   = 0x10 // MPEG-4 visual
	streamTypeAAC     = 0x0F // AAC (ADTS)
	streamTypeG711A   = 0x90 // GB/T 28181 惯例: G.711a
	streamTypeG711U   = 0x91 // GB/T 28181 惯例: G.711u
	streamTypeG7221   = 0x92 // GB/T 28181 惯例: G.722.1
	streamTypeG7231   = 0x93 // GB/T 28181 惯例: G.723.1
	streamTypeG729    = 0x99 // GB/T 28181 惯例: G.729
)

// Info 为从 PS 数据中提取的流类型信息。
type Info struct {
	HasVideo   bool
	HasAudio   bool
	VideoCodec string // "H.264" / "H.265" / "MPEG-2" / "MPEG-4" / ""（未识别）
	AudioCodec string // "G.711a" / "G.711u" / "AAC" / ...
}

var (
	packStart = []byte{0x00, 0x00, 0x01, 0xBA}
	psmStart  = []byte{0x00, 0x00, 0x01, 0xBC}
	mpeg2Pic  = []byte{0x00, 0x00, 0x01, 0x00} // MPEG-2 picture_start_code
)

// streamTypeName 将 PSM stream_type 映射为可读编码名。
func streamTypeName(t byte) string {
	switch t {
	case streamTypeH264:
		return "H.264"
	case streamTypeH265:
		return "H.265"
	case streamTypeMPEG2:
		return "MPEG-2"
	case streamTypeMPEG4:
		return "MPEG-4"
	case streamTypeG711A:
		return "G.711a"
	case streamTypeG711U:
		return "G.711u"
	case streamTypeG7221:
		return "G.722.1"
	case streamTypeG7231:
		return "G.723.1"
	case streamTypeG729:
		return "G.729"
	case streamTypeAAC:
		return "AAC"
	}
	return ""
}

func isVideoType(t byte) bool {
	return t == streamTypeH264 || t == streamTypeH265 || t == streamTypeMPEG2 || t == streamTypeMPEG4
}

func isAudioType(t byte) bool {
	return streamTypeName(t) != "" && !isVideoType(t)
}

// ParseInfo 从一个 RTP 分片（PS 数据的一部分）中提取流类型信息。
// PSM 通常位于 PS 流的 pack 头之后（首个 RTP 分片），后续分片返回零值。
func ParseInfo(payload []byte) Info {
	var info Info

	psm := bytes.Index(payload, psmStart)
	if psm < 0 {
		return info
	}

	// PSM 头：00 00 01 BC + packet_length(2B) + 6B 保留/流数目 + program_stream_map_length(2B)
	// elementary_stream_map 起始偏移 = psm + 6 + 2 + 2 + 2（核对 GB28181 实抓包偏移，保守解析）
	if psm+14 > len(payload) {
		return info
	}
	esMapLen := int(payload[psm+10])<<8 | int(payload[psm+11])
	base := psm + 12
	if esMapLen <= 0 || base+esMapLen > len(payload) {
		esMapLen = len(payload) - base
		if esMapLen <= 0 {
			return info
		}
	}

	// elementary_stream_map: N x (stream_type 1B + elementary_stream_id 1B)
	for i := 0; i+2 <= esMapLen; i += 2 {
		st := payload[base+i]
		name := streamTypeName(st)
		if isVideoType(st) && !info.HasVideo {
			info.HasVideo = true
			info.VideoCodec = name
		}
		if isAudioType(st) && !info.HasAudio {
			info.HasAudio = true
			info.AudioCodec = name
		}
	}
	return info
}

// DetectIFrame 在视频数据分片中检测关键帧（I 帧）起始。
// codecHint 为 ParseInfo 识别出的编码名，"" 时自动探测。
func DetectIFrame(payload []byte, codecHint string) bool {
	switch codecHint {
	case "H.264":
		return detectH264IFrame(payload)
	case "H.265":
		return detectH265IFrame(payload)
	case "MPEG-2", "MPEG-4":
		return detectMPEG2IFrame(payload)
	}
	// 未知编码：逐一探测
	return detectH264IFrame(payload) || detectH265IFrame(payload) || detectMPEG2IFrame(payload)
}

// detectH264IFrame 检测 AnnexB NAL type 5（IDR）。
func detectH264IFrame(payload []byte) bool {
	for _, sc := range [][]byte{
		{0x00, 0x00, 0x00, 0x01, 0x65},
		{0x00, 0x00, 0x01, 0x65},
	} {
		if bytes.Contains(payload, sc) {
			return true
		}
	}
	return false
}

// detectH265IFrame 检测 HEVC NAL type 19/20（IDR_W_RADL / IDR_N_LP）。
// NAL header 2 字节：forbidden_zero_bit=0，type=(b0>>1)&0x3F。
func detectH265IFrame(payload []byte) bool {
	n := len(payload)
	for i := 0; i+6 <= n; i++ {
		if payload[i] != 0 || payload[i+1] != 0 {
			continue
		}
		var hdrIdx int
		if payload[i+2] == 0x00 && payload[i+3] == 0x01 && payload[i+4] != 0x00 {
			// 4 字节起始码 00 00 00 01，NAL header 位于 i+4
			hdrIdx = i + 4
		} else if payload[i+2] == 0x01 && payload[i+3] != 0x00 {
			// 3 字节起始码 00 00 01，NAL header 位于 i+3
			hdrIdx = i + 3
		} else {
			continue
		}
		if hdrIdx+1 >= n {
			continue
		}
		b0, b1 := payload[hdrIdx], payload[hdrIdx+1]
		if b0&0x80 != 0 { // forbidden bit
			continue
		}
		nalType := (int(b0) >> 1) & 0x3F
		if nalType == 19 || nalType == 20 {
			if b1&0x80 == 0 { // nuh_layer_id 高位为 0（正常流）
				return true
			}
		}
	}
	return false
}

// detectMPEG2IFrame 检测 MPEG-2/4 picture header 中的 I 帧类型（picture_coding_type=001）。
func detectMPEG2IFrame(payload []byte) bool {
	n := len(payload)
	for i := 0; i+5 <= n; i++ {
		if payload[i] == 0 && payload[i+1] == 0 && payload[i+2] == 0x01 && payload[i+3] == 0x00 {
			// temporal_reference(10b) + picture_coding_type(3b, MSB first)
			b := payload[i+4]
			if (b>>3)&0x07 == 0x01 {
				return true
			}
		}
	}
	return false
}

// MediaAnalyzer 对 RTP 载荷做持续分析，汇总流类型与关键帧统计。
// 并发安全（OnPacket 回调线程调用）。
type MediaAnalyzer struct {
	mu sync.Mutex

	info Info

	iframes        int
	haveLastIFrame bool
	lastIFrameTS   uint32
	maxIFrameGap   float64 // 秒（基于 RTP 90kHz 时钟）

	packets int
}

// AnalyzeRTP 分析一个 RTP 载荷。
func (a *MediaAnalyzer) AnalyzeRTP(payload []byte, timestamp uint32) {
	if len(payload) < 5 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	a.packets++
	if inf := ParseInfo(payload); inf.VideoCodec != "" && a.info.VideoCodec == "" {
		a.info = inf
	} else if inf.AudioCodec != "" && a.info.AudioCodec == "" && !a.info.HasAudio {
		a.info.HasAudio = true
		a.info.AudioCodec = inf.AudioCodec
	}

	if DetectIFrame(payload, a.info.VideoCodec) {
		a.iframes++
		if a.haveLastIFrame {
			// RTP 90kHz 时钟差（无符号减法自动处理回绕）
			gap := float64(uint64(timestamp-a.lastIFrameTS)) / 90000.0
			if gap > 0 && gap > a.maxIFrameGap {
				a.maxIFrameGap = gap
			}
		}
		a.lastIFrameTS = timestamp
		a.haveLastIFrame = true
	}
}

// Report 为分析汇总结果。
type Report struct {
	HasVideo        bool
	HasAudio        bool
	VideoCodec      string
	AudioCodec      string
	IFrames         int     // 检测到的 I 帧数
	MaxIFrameGapSec float64 // 相邻 I 帧最大间隔（秒）
	PacketsAnalyzed int
}

// HasMeaningfulVideo 返回是否采集到了可判定的视频帧信息。
func (r Report) HasMeaningfulVideo() bool { return r.PacketsAnalyzed >= 50 }

// Report 返回当前汇总（durationSec 仅用于报告展示）。
func (a *MediaAnalyzer) Report() Report {
	a.mu.Lock()
	defer a.mu.Unlock()
	return Report{
		HasVideo:        a.info.HasVideo,
		HasAudio:        a.info.HasAudio,
		VideoCodec:      a.info.VideoCodec,
		AudioCodec:      a.info.AudioCodec,
		IFrames:         a.iframes,
		MaxIFrameGapSec: a.maxIFrameGap,
		PacketsAnalyzed: a.packets,
	}
}
