package sip

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// SDPInfo 为解析后的 SDP 媒体描述。
type SDPInfo struct {
	Version      string
	Origin       string
	SessionName  string
	ConnectionIP string
	IPAddress    string // c= 行 IP
	MediaType    string // video / audio
	Port         int
	Transport    string // RTP/AVP
	PayloadType  int
	SSRC         string // y= 字段（国标扩展）
	Subject      string // s= 字段
	Attributes   map[string]string
}

// InviteFact 为 INVITE 环节事实。
type InviteFact struct {
	DeviceID   string
	ChannelID  string
	StatusCode int
	SDP        *SDPInfo
	TS         time.Time
	ErrCode    string
	ErrDetail  string
}

// ParseSDP 从 SDP 文本解析媒体描述。
func ParseSDP(body string) *SDPInfo {
	sdp := &SDPInfo{Attributes: map[string]string{}}
	lines := strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n")
	for _, ln := range lines {
		ln = strings.TrimSpace(ln)
		if len(ln) < 2 || ln[1] != '=' {
			continue
		}
		prefix := ln[0]
		value := strings.TrimSpace(ln[2:])
		switch prefix {
		case 'v':
			sdp.Version = value
		case 'o':
			sdp.Origin = value
		case 's':
			sdp.SessionName = value
			sdp.Subject = value
		case 'c':
			sdp.ConnectionIP = value
			parts := strings.Fields(value)
			if len(parts) >= 3 {
				sdp.IPAddress = parts[2]
			}
		case 'm':
			// m=video 6000 RTP/AVP 96
			parts := strings.Fields(value)
			if len(parts) >= 4 {
				sdp.MediaType = parts[0]
				sdp.Port, _ = strconv.Atoi(parts[1])
				sdp.Transport = parts[2]
				sdp.PayloadType, _ = strconv.Atoi(parts[3])
			}
		case 'y':
			sdp.SSRC = value
		default:
			// 同前缀多行属性（如 a=rtpmap 与 a=sendrecv 并存）必须全部保留，
			// 相互覆盖会导致方向检测/加密检测失真
			if prev, ok := sdp.Attributes[string(prefix)]; ok {
				sdp.Attributes[string(prefix)] = prev + "\n" + value
			} else {
				sdp.Attributes[string(prefix)] = value
			}
		}
	}
	return sdp
}

// SDPValidations 校验 SDP 中的国标合规性问题。
func SDPValidations(sdp *SDPInfo) []Deviation {
	var devs []Deviation
	if sdp == nil {
		devs = append(devs, Deviation{Kind: "sdp_missing", Detail: "200 OK 应答缺少 SDP 报文体"})
		return devs
	}

	// y= 字段（国标 SSRC）必须存在
	if sdp.SSRC == "" {
		devs = append(devs, Deviation{Kind: "sdp_no_ssrc", Detail: "SDP 缺少 y= 字段（国标 SSRC 扩展），上级平台无法关联 RTP 流"})
	} else if len(sdp.SSRC) != 10 {
		devs = append(devs, Deviation{Kind: "sdp_ssrc_length", Detail: fmt.Sprintf("y= 字段长度=%d，国标要求 10 位: %s", len(sdp.SSRC), sdp.SSRC)})
	}

	// s= 字段不应为空
	if sdp.SessionName == "" {
		devs = append(devs, Deviation{Kind: "sdp_no_session_name", Detail: "SDP 缺少 s= 字段"})
	}

	// 媒体端口不应为 0
	if sdp.Port == 0 {
		devs = append(devs, Deviation{Kind: "sdp_port_zero", Detail: "SDP 媒体端口为 0，设备未分配媒体端口"})
	}

	// c= 行 IP 不应为私网地址（跨网段场景）
	if sdp.IPAddress != "" && isPrivateIP(sdp.IPAddress) {
		devs = append(devs, Deviation{Kind: "sdp_private_ip", Detail: fmt.Sprintf("SDP c= 行地址 %s 为私网地址，跨网段拉流可能不可达", sdp.IPAddress)})
	}

	return devs
}

// isPrivateIP 判断 IP 是否为私网/保留地址。
func isPrivateIP(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	if parsed.IsPrivate() || parsed.IsLoopback() {
		return true
	}
	// 100.64.0.0/10 运营商级 NAT (CGNAT)
	// net.ParseIP 返回 16 字节，IPv4 地址存储在后 4 字节 [12:16]
	if v4 := parsed.To4(); v4 != nil {
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return true
		}
	}
	return false
}

// SSRCFromYField 从 y= 字段解析 SSRC（10 位数字，前 1 位表示流方向）。
// 0=实时，1=历史，前 5-6 位为行政域码低位。
func SSRCFromYField(y string) string {
	if len(y) != 10 {
		return ""
	}
	for i := 0; i < len(y); i++ {
		if y[i] < '0' || y[i] > '9' {
			return ""
		}
	}
	return y
}

// BuildInviteSDP 构造平台侧 INVITE 请求的 SDP（模拟上级平台点播）。
func BuildInviteSDP(channelID, platformIP string, mediaPort int, ssrc string) string {
	return fmt.Sprintf("v=0\r\n"+
		"o=%s 0 0 IN IP4 %s\r\n"+
		"s=Play\r\n"+
		"c=IN IP4 %s\r\n"+
		"t=0 0\r\n"+
		"m=video %d RTP/AVP 96\r\n"+
		"a=rtpmap:96 PS/90000\r\n"+
		"a=recvonly\r\n"+
		"y=%s\r\n", channelID, platformIP, platformIP, mediaPort, ssrc)
}

// BuildPlaybackSDP 构造录像回放 INVITE 的 SDP（GB/T 28181 §9.5）。
// 与实时点播的区别：s=Playback、u=通道:0、t=携带检索到的时间范围。
func BuildPlaybackSDP(channelID, platformIP string, mediaPort int, ssrc string, startTime, endTime time.Time) string {
	const tfmt = "2006-01-02T15:04:05"
	return fmt.Sprintf("v=0\r\n"+
		"o=%s 0 0 IN IP4 %s\r\n"+
		"s=Playback\r\n"+
		"u=%s:0\r\n"+
		"c=IN IP4 %s\r\n"+
		"t=%s %s\r\n"+
		"m=video %d RTP/AVP 96\r\n"+
		"a=rtpmap:96 PS/90000\r\n"+
		"a=recvonly\r\n"+
		"y=%s\r\n", channelID, platformIP, channelID, platformIP,
		startTime.Format(tfmt), endTime.Format(tfmt), mediaPort, ssrc)
}

// InviteFactFromResponse 从 INVITE 应答中提取事实。
func InviteFactFromResponse(resp *SipMessage, channelID string) InviteFact {
	fact := InviteFact{
		ChannelID:  channelID,
		StatusCode: resp.StatusCode,
		TS:         time.Now(),
	}
	if resp.StatusCode == 200 && len(resp.Body) > 0 {
		sdp := ParseSDP(resp.BodyText())
		fact.SDP = sdp
		// 执行 SDP 校验，将偏差记入 ErrDetail
		devs := SDPValidations(sdp)
		for _, d := range devs {
			if fact.ErrDetail != "" {
				fact.ErrDetail += "; "
			}
			fact.ErrDetail += d.Detail
		}
	}
	return fact
}

// InviteDialog 保存一次成功点播建立的会话上下文（RFC 3261 §12 Dialog）。
// SendBye 必须在原 dialog 内发送：沿用 Call-ID / From tag / To tag 并
// 递增 CSeq，否则真机会回 481 Call/Transaction Does Not Exist 并继续推流。
type InviteDialog struct {
	CallID    string
	LocalFrom string // 本端 From 头（含 tag）
	RemoteTo  string // 对端 To 头（含 200 OK 返回的 tag）
	NextCSeq  int
	Target    string // 对端地址 host:port
	Transport string
}

// SendInvite 平台向设备发送 INVITE 请求（实时点播）。
// 返回设备最终应答（自动跳过 100 Trying / 180 Ringing 等临时响应）。
// 成功建立会话后 dialog 会记录到角色中，供 SendBye 在原会话内挂断。
func (r *DeviceSideRole) SendInvite(deviceID, channelID string, mediaPort int, ssrc string) (*SipMessage, error) {
	session, ok := r.Session(deviceID)
	if !ok {
		return nil, fmt.Errorf("设备 %s 未注册", deviceID)
	}
	platformIP := r.advertisedHost(session.LastRegisterAddr)
	sdp := BuildInviteSDP(channelID, platformIP, mediaPort, ssrc)
	return r.sendInviteWithSDP(deviceID, channelID, mediaPort, ssrc, sdp)
}

// SendPlaybackInvite 平台向设备发送录像回放 INVITE（s=Playback + 时间范围）。
// 前置条件：录像检索（QueryRecordInfo）已返回记录，调用方从记录项取时间范围。
// 成功建立会话后同样记录 dialog，SendBye 可在原会话内挂断。
func (r *DeviceSideRole) SendPlaybackInvite(deviceID, channelID string, mediaPort int, ssrc string, startTime, endTime time.Time) (*SipMessage, error) {
	session, ok := r.Session(deviceID)
	if !ok {
		return nil, fmt.Errorf("设备 %s 未注册", deviceID)
	}
	platformIP := r.advertisedHost(session.LastRegisterAddr)
	sdp := BuildPlaybackSDP(channelID, platformIP, mediaPort, ssrc, startTime, endTime)
	return r.sendInviteWithSDP(deviceID, channelID, mediaPort, ssrc, sdp)
}

// sendInviteWithSDP 发送带指定 SDP 的 INVITE 并等待最终应答（实时点播/回放共用核心）。
func (r *DeviceSideRole) sendInviteWithSDP(deviceID, channelID string, mediaPort int, ssrc, sdp string) (*SipMessage, error) {
	session, ok := r.Session(deviceID)
	if !ok {
		return nil, fmt.Errorf("设备 %s 未注册", deviceID)
	}

	callID := randToken(16)
	tag := randToken(8)
	branch := "z9hG4bK" + randToken(10)
	uri := "sip:" + channelID + "@" + r.cfg.ServerID
	cseq := r.nextPlatformCSeq()
	// Via/Contact/SDP 必须使用对外可达的本机出口 IP（PROTO-05）：
	// 监听 0.0.0.0 时若把 0.0.0.0 填进 Via，严格遵循 RFC 3261 的
	// 设备/NAT 网关无法回送响应；若 SDP 回退 127.0.0.1，真机会向自己推流。
	platformIP := r.advertisedHost(session.LastRegisterAddr)
	localAddr := fmt.Sprintf("%s:%d", platformIP, r.LocalPort())

	// Via 协议必须与会话实际传输一致，部分设备按 Via 协议回送响应
	viaProto := "UDP"
	if strings.EqualFold(session.Transport, "tcp") {
		viaProto = "TCP"
	}

	msg := NewRequest("INVITE", uri, callID, cseq)
	msg.Headers.Set("Via", fmt.Sprintf("SIP/2.0/%s %s;branch=%s", viaProto, localAddr, branch))
	msg.Headers.Set("From", fmt.Sprintf("<sip:%s@%s>;tag=%s", r.cfg.ServerID, r.cfg.ServerID, tag))
	msg.Headers.Set("To", fmt.Sprintf("<sip:%s@%s>", channelID, r.cfg.ServerID))
	msg.Headers.Set("Max-Forwards", "70")
	msg.Headers.Set("Contact", fmt.Sprintf("<sip:%s@%s>", r.cfg.ServerID, localAddr))
	msg.Headers.Set("Content-Type", "application/sdp")
	// 国标 Subject 格式：主叫编码:0,被叫编码:0（PROTO-05：接收方应为平台编码）
	msg.Headers.Set("Subject", fmt.Sprintf("%s:0,%s:0", channelID, r.cfg.ServerID))
	msg.Body = []byte(sdp)

	t := r.transportFor(session.Transport)
	if t == nil {
		return nil, fmt.Errorf("传输层不可用")
	}
	target := session.LastRegisterAddr

	// 关键：先注册应答通道再发送报文。
	// UDP 往返亚毫秒级，若先发送后注册，设备响应会在通道就绪前到达并被丢弃，
	// 导致本端白等超时、误报“点播失败”。
	respCh := make(chan *SipMessage, 4)
	r.mu.Lock()
	if r.pendingInvites == nil {
		r.pendingInvites = map[string]chan *SipMessage{}
	}
	r.pendingInvites[callID] = respCh
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.pendingInvites, callID)
		r.mu.Unlock()
	}()

	if err := r.sendRaw(t, msg.Bytes(), target); err != nil {
		return nil, fmt.Errorf("发送 INVITE 失败: %w", err)
	}

	// 同时需要处理 ACK
	// 对于 200 OK，需要发送 ACK
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()

	// 循环跳过临时响应（1xx），只把最终响应（≥200）交给调用方。
	// 绝大多数摄像头收到 INVITE 后会先回 100 Trying 或 180 Ringing。
	for {
		select {
		case resp := <-respCh:
			if resp.StatusCode >= 100 && resp.StatusCode < 200 {
				continue // 临时响应，继续等待最终应答
			}
			if resp.StatusCode == 200 {
				// 发送 ACK。ACK 的 branch 必须与 INVITE 不同
				//（RFC 3261 §13.2.2.4，复用会被当作重传丢弃）
				ack := NewRequest("ACK", uri, callID, cseq)
				ack.Headers.Set("Via", fmt.Sprintf("SIP/2.0/%s %s;branch=z9hG4bK%s", viaProto, localAddr, randToken(10)))
				ack.Headers.Set("From", fmt.Sprintf("<sip:%s@%s>;tag=%s", r.cfg.ServerID, r.cfg.ServerID, tag))
				ack.Headers.Set("To", resp.Headers.Get("to"))
				ack.Headers.Set("Max-Forwards", "70")
				_ = r.sendRaw(t, ack.Bytes(), target)

				// 保存 dialog（PROTO-02）：SendBye 需在原会话内挂断
				r.mu.Lock()
				if r.dialogs == nil {
					r.dialogs = map[string]*InviteDialog{}
				}
				r.dialogs[deviceID] = &InviteDialog{
					CallID:    callID,
					LocalFrom: msg.Headers.Get("from"),
					RemoteTo:  resp.Headers.Get("to"),
					NextCSeq:  cseq + 1,
					Target:    target,
					Transport: session.Transport,
				}
				r.mu.Unlock()
			}
			return resp, nil
		case <-timer.C:
			return nil, fmt.Errorf("等待 INVITE 应答超时")
		case <-r.stopCh:
			return nil, fmt.Errorf("已停止")
		}
	}
}

// SendBye 平台向设备发送 BYE 请求（结束点播会话，停止媒体流）。
// 点播测试结束后必须挂断，否则设备会持续推流，占用编码资源，
// 并导致随后的重复体检因并发流数耗尽被拒（486），产生假故障。
// 若此前 SendInvite 已成功建立 dialog，则严格在原 dialog 内发送
// （RFC 3261 §15.1.1：沿用 Call-ID / From tag / To tag，CSeq 递增）。
func (r *DeviceSideRole) SendBye(deviceID, channelID string) error {
	session, ok := r.Session(deviceID)
	if !ok {
		return fmt.Errorf("设备 %s 未注册", deviceID)
	}

	// 取出并删除已记录的 dialog
	r.mu.Lock()
	dlg := r.dialogs[deviceID]
	if dlg != nil {
		delete(r.dialogs, deviceID)
	}
	r.mu.Unlock()

	platformIP := r.advertisedHost(session.LastRegisterAddr)
	localAddr := fmt.Sprintf("%s:%d", platformIP, r.LocalPort())
	uri := "sip:" + channelID + "@" + r.cfg.ServerID

	viaProto := "UDP"
	if strings.EqualFold(session.Transport, "tcp") {
		viaProto = "TCP"
	}

	t := r.transportFor(session.Transport)
	if t == nil {
		return fmt.Errorf("传输层不可用")
	}
	target := session.LastRegisterAddr
	if dlg != nil {
		target = dlg.Target
	}

	var msg *SipMessage
	if dlg != nil {
		// dialog 内 BYE：沿用原会话标识（PROTO-02）
		msg = NewRequest("BYE", uri, dlg.CallID, dlg.NextCSeq)
		msg.Headers.Set("Via", fmt.Sprintf("SIP/2.0/%s %s;branch=z9hG4bK%s", viaProto, localAddr, randToken(10)))
		msg.Headers.Set("From", dlg.LocalFrom)
		msg.Headers.Set("To", dlg.RemoteTo)
		msg.Headers.Set("Max-Forwards", "70")
	} else {
		// 无已记录 dialog（如点播失败后兜底清理），退化为独立 BYE
		callID := randToken(16)
		tag := randToken(8)
		cseq := r.nextPlatformCSeq()
		msg = NewRequest("BYE", uri, callID, cseq)
		msg.Headers.Set("Via", fmt.Sprintf("SIP/2.0/%s %s;branch=z9hG4bK%s", viaProto, localAddr, randToken(10)))
		msg.Headers.Set("From", fmt.Sprintf("<sip:%s@%s>;tag=%s", r.cfg.ServerID, r.cfg.ServerID, tag))
		msg.Headers.Set("To", fmt.Sprintf("<sip:%s@%s>", channelID, r.cfg.ServerID))
		msg.Headers.Set("Max-Forwards", "70")
	}

	if err := r.sendRaw(t, msg.Bytes(), target); err != nil {
		return fmt.Errorf("发送 BYE 失败: %w", err)
	}
	return nil
}
