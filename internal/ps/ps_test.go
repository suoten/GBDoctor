package ps

import (
	"bytes"
	"sync"
	"testing"
)

// buildPSM 构造一个带 elementary_stream_map 的 PSM 分片。
func buildPSM(streamTypes map[byte]byte) []byte {
	// 00 00 01 BC + len(2) + 6B 头(含 map len 2B) + map
	var esMap bytes.Buffer
	for id, st := range streamTypes {
		esMap.WriteByte(st)
		esMap.WriteByte(id)
	}
	psmLen := 2 + 6 + esMap.Len()
	buf := []byte{0x00, 0x00, 0x01, 0xBC}
	buf = append(buf, byte(psmLen>>8), byte(psmLen))
	buf = append(buf, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00) // 保留字段
	buf = append(buf, byte(esMap.Len()>>8), byte(esMap.Len()))
	buf = append(buf, esMap.Bytes()...)
	return buf
}

func TestParseInfoH264(t *testing.T) {
	payload := buildPSM(map[byte]byte{0xE0: streamTypeH264, 0xC0: streamTypeG711A})
	info := ParseInfo(payload)
	if !info.HasVideo || info.VideoCodec != "H.264" {
		t.Errorf("ParseInfo VideoCodec = %q, want H.264", info.VideoCodec)
	}
	if !info.HasAudio || info.AudioCodec != "G.711a" {
		t.Errorf("ParseInfo AudioCodec = %q, want G.711a", info.AudioCodec)
	}
}

func TestParseInfoH265(t *testing.T) {
	payload := buildPSM(map[byte]byte{0xE0: streamTypeH265})
	info := ParseInfo(payload)
	if !info.HasVideo || info.VideoCodec != "H.265" {
		t.Errorf("ParseInfo VideoCodec = %q, want H.265", info.VideoCodec)
	}
}

func TestParseInfoNoPSM(t *testing.T) {
	info := ParseInfo([]byte{0x00, 0x00, 0x01, 0xBA, 0x01, 0x02, 0x03})
	if info.HasVideo || info.HasAudio {
		t.Error("无 PSM 分片应返回零值 Info")
	}
}

func TestParseInfoTruncated(t *testing.T) {
	payload := buildPSM(map[byte]byte{0xE0: streamTypeH264})
	info := ParseInfo(payload[:8]) // 截断不 panic
	if info.VideoCodec != "" {
		t.Errorf("截断分片应返回空 codec, got %q", info.VideoCodec)
	}
}

func TestDetectH264IFrame(t *testing.T) {
	// IDR (NAL type 5) with 4-byte start code
	iframe := []byte{0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1E,
		0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x00}
	if !DetectIFrame(iframe, "H.264") {
		t.Error("H.264 IDR 未检出")
	}

	// 仅 SPS/PPS（非 I 帧）
	nonIFrame := []byte{0x00, 0x00, 0x00, 0x01, 0x67, 0x42,
		0x00, 0x00, 0x00, 0x01, 0x68, 0xCE, 0x30}
	if DetectIFrame(nonIFrame, "H.264") {
		t.Error("SPS/PPS 被误判为 I 帧")
	}
}

func TestDetectH265IFrame(t *testing.T) {
	// HEVC IDR_W_RADL (type 19): 00 00 00 01 26 01
	idr := []byte{0x00, 0x00, 0x00, 0x01, 0x26, 0x01, 0xAF, 0x09}
	if !DetectIFrame(idr, "H.265") {
		t.Error("H.265 IDR (type 19) 未检出")
	}
	// IDR_N_LP (type 20): 28 01
	idr20 := []byte{0x00, 0x00, 0x00, 0x01, 0x28, 0x01, 0x34, 0x11}
	if !DetectIFrame(idr20, "H.265") {
		t.Error("H.265 IDR (type 20) 未检出")
	}
	// 非 IDR（type 1 trailing picture: b0 = 0x02）
	nonIDR := []byte{0x00, 0x00, 0x00, 0x01, 0x02, 0x01, 0x77, 0x11}
	if DetectIFrame(nonIDR, "H.265") {
		t.Error("H.265 非 IDR 被误判")
	}
}

func TestDetectMPEG2IFrame(t *testing.T) {
	// picture header + coding type 001 (I)
	ipic := []byte{0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x50}
	if !DetectIFrame(ipic, "MPEG-2") {
		t.Error("MPEG-2 I 帧未检出")
	}
	// P 帧 (coding type 010 → (b>>3)&7 == 2)
	ppic := []byte{0x00, 0x00, 0x01, 0x00, 0x10, 0x00, 0x50}
	if DetectIFrame(ppic, "MPEG-2") {
		t.Error("MPEG-2 P 帧被误判为 I 帧")
	}
}

func TestMediaAnalyzerLifecycle(t *testing.T) {
	a := &MediaAnalyzer{}
	// PSM 声明 H.264
	a.AnalyzeRTP(buildPSM(map[byte]byte{0xE0: streamTypeH264}), 90000)
	r := a.Report()
	if r.VideoCodec != "H.264" {
		t.Errorf("analyzer codec = %q, want H.264", r.VideoCodec)
	}

	// 两个 I 帧（间隔 3 秒）
	a.AnalyzeRTP([]byte{0x00, 0x00, 0x00, 0x01, 0x65}, 90000+270000)
	a.AnalyzeRTP([]byte{0x00, 0x00, 0x00, 0x01, 0x65}, 90000+270000+360000) // 间隔 4s
	r = a.Report()
	if r.IFrames != 2 {
		t.Errorf("IFrames = %d, want 2", r.IFrames)
	}
	if r.MaxIFrameGapSec != 4.0 {
		t.Errorf("MaxIFrameGapSec = %v, want 4.0", r.MaxIFrameGapSec)
	}
	if !r.HasVideo {
		t.Error("HasVideo = false")
	}
}

func TestMediaAnalyzerTimestampWrap(t *testing.T) {
	a := &MediaAnalyzer{}
	a.AnalyzeRTP([]byte{0x00, 0x00, 0x00, 0x01, 0x65}, 0xFFFFFF00)
	a.AnalyzeRTP([]byte{0x00, 0x00, 0x00, 0x01, 0x65}, 0x00000100) // 回绕后 +512 ticks ≈ 5.7ms
	r := a.Report()
	if r.MaxIFrameGapSec > 1.0 {
		t.Errorf("回绕后被误判为大间隔: %v", r.MaxIFrameGapSec)
	}
}

func TestMediaAnalyzerConcurrent(t *testing.T) {
	a := &MediaAnalyzer{}
	a.AnalyzeRTP(buildPSM(map[byte]byte{0xE0: streamTypeH264}), 90000)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				a.AnalyzeRTP([]byte{0x00, 0x00, 0x00, 0x01, 0x65}, uint32(90000 + j*3000))
			}
		}()
	}
	wg.Wait()
	r := a.Report()
	if r.IFrames != 800 {
		t.Errorf("并发下 IFrames = %d, want 800", r.IFrames)
	}
}
