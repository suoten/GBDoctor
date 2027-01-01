// Package diag 实现体检流程引擎（诊断编排层）。
//
// 引擎按环节分段推进：注册→保活→目录→点播→媒体流→时钟，
// 每个环节产出事实 → 规则引擎匹配 → 产出 Issue → 汇总报告。
// 设计铁律（spec 3.4）：
//   1. 故障现象 → 报文证据 → 人话解释 → 修复建议
//   2. 分段推进：注册通了才测目录，目录通了才测点播
//   3. 报告可转发：一页纸说清问题
package diag

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gbdoctor/internal/ps"
	"gbdoctor/internal/rules"
	"gbdoctor/internal/sip"
)

// CheckStage 为体检环节状态。
type CheckStage string

const (
	StageRegister   CheckStage = "register"
	StageKeepalive  CheckStage = "keepalive"
	StageCatalog    CheckStage = "catalog"
	StageInvite     CheckStage = "invite"
	StageRTP        CheckStage = "rtp"
	StageClock      CheckStage = "clock"
	StageDeviceInfo CheckStage = "deviceinfo"
	StagePTZ        CheckStage = "ptz"
	StageAlarm      CheckStage = "alarm"
	StageRecord     CheckStage = "record"
	StageVoice      CheckStage = "voice"
	StageGB2022     CheckStage = "gb2022"
	StageCascade    CheckStage = "cascade"
)

// StageResult 为单个环节的检查结果。
type StageResult struct {
	Stage     CheckStage
	Passed    bool
	Skipped   bool // 因前置环节失败而跳过
	Issues    []sip.Issue
	Facts     []string // 人话事实描述
	Evidence  []sip.Evidence
	Duration  time.Duration
	StartTime time.Time
}

// ReportData 为完整体检报告数据。
type ReportData struct {
	ReportID      string
	DeviceID      string
	StartTime     time.Time
	EndTime       time.Time
	TotalDuration time.Duration
	Score         int // 0-100
	Passed        bool
	Stages        []StageResult
	AllIssues     []sip.Issue
	EvidenceCount int
	RuleCount     int
}

// CheckConfig 为体检配置。
type CheckConfig struct {
	DeviceID        string
	ServerAddr      string // 平台地址（模拟摄像头模式用）
	Password        string
	Transport       string // udp/tcp
	CatalogTimeout  time.Duration
	InviteTimeout   time.Duration
	RTPDuration     time.Duration // 接收 RTP 流的持续时间
	KeepaliveWindow time.Duration // 保活观察窗（等待第一包心跳的最长时间）
	SkipCatalog     bool
	SkipInvite      bool
	SkipRTP         bool
	SkipClock       bool
	SkipDeviceInfo  bool
	SkipPTZ         bool
	SkipAlarm       bool
	SkipRecord      bool
	SkipVoice       bool
	SkipGB2022      bool
	SkipCascade     bool
}

// Engine 为体检引擎。
type Engine struct {
	role        *sip.DeviceSideRole
	ruleEngine  *sip.RuleEngine
	cfg         CheckConfig
	mu          sync.Mutex            // 保护 lastInviteFact/lastInviteSDP/clockFact/rtpReceiver
	rtpReceiver *sip.RTPReceiver      // RTP 接收器（checkInvite 启动，checkRTP 分析）
	lastInviteSDP   *sip.SDPInfo      // 点播应答 SDP（供 GB2022 检测复用真实数据）
	lastInviteFact  *sip.InviteFact
	clockFact       *sip.ClockFact   // 设备上报告警中的时间偏差（异步收集）
	// 目录通道快照：写少读多（checkCatalog 写一次，selectChannel 高频读），
	// 用 atomic 快照替代 e.mu，selectChannel 从此无锁——从根源消除
	// "外层持锁调用 selectChannel" 死锁模式（DEBT-01 根治）。
	catalogSnap atomic.Pointer[[]sip.CatalogItem]
	// PS 媒体流分析器（阶段二画质诊断）：checkInvite 采集，checkRTP 报告
	mediaAnalyzer ps.MediaAnalyzer
	// 体检取消上下文（RunContext 设置，Run 结束清空）。
	ctx context.Context
}

// selectChannel 返回点播/控制应使用的通道 ID。
// NVR/多通道设备的点播、BYE、PTZ 必须发往具体视频通道（20 位编码第 11-13 位
// 类型码 131/132），全程使用 DeviceID 会返回 400/404（PROTO-04）。
// 优先选择 Status=ON 的视频通道；无目录数据（单通道设备）时回退设备 ID。
// 注意：本方法无锁，可在任何位置调用（包括持锁区）。
func (e *Engine) selectChannel() string {
	if snap := e.catalogSnap.Load(); snap != nil {
		// 优先在线视频通道
		for _, item := range *snap {
			if isVideoChannelCode(item.DeviceID) && strings.EqualFold(item.Status, "ON") {
				return item.DeviceID
			}
		}
		// 其次任意视频通道
		for _, item := range *snap {
			if isVideoChannelCode(item.DeviceID) {
				return item.DeviceID
			}
		}
	}
	return e.cfg.DeviceID
}

// canceled 返回体检是否已被取消（context 已贯穿时）。
func (e *Engine) canceled() bool {
	if e.ctx == nil {
		return false
	}
	select {
	case <-e.ctx.Done():
		return true
	default:
		return false
	}
}

// ctxDone 返回取消信号 channel；未设置 ctx 时返回 nil（select 中该分支永不触发）。
func (e *Engine) ctxDone() <-chan struct{} {
	if e.ctx == nil {
		return nil
	}
	return e.ctx.Done()
}

// isVideoChannelCode 判断 20 位编码是否为视频通道（类型码 131/132）。
func isVideoChannelCode(code string) bool {
	if len(code) != 20 {
		return false
	}
	return strings.HasPrefix(code[10:], "131") || strings.HasPrefix(code[10:], "132")
}

// NewEngine 创建体检引擎。
func NewEngine(role *sip.DeviceSideRole, ruleEngine *sip.RuleEngine, cfg CheckConfig) *Engine {
	return &Engine{
		role:       role,
		ruleEngine: ruleEngine,
		cfg:        cfg,
	}
}

// RuleEngine 返回规则引擎（供批量体检复用）。
func (e *Engine) RuleEngine() *sip.RuleEngine { return e.ruleEngine }

// NewDefaultEngine 创建使用内置规则的体检引擎。
func NewDefaultEngine(role *sip.DeviceSideRole, cfg CheckConfig) (*Engine, error) {
	re, err := rules.NewEngineWithBuiltinRules()
	if err != nil {
		return nil, fmt.Errorf("加载规则引擎失败: %w", err)
	}
	return NewEngine(role, re, cfg), nil
}

// Run 执行全链路体检（分段推进）。兼容旧签名，不可取消。
func (e *Engine) Run() *ReportData {
	return e.RunContext(context.Background())
}

// cancelledStage 返回"体检已被取消"的跳过结果。
func (e *Engine) cancelledStage(stage CheckStage) *StageResult {
	return &StageResult{Stage: stage, Skipped: true, Facts: []string{"体检已被用户取消"}}
}

// runOrSkip 未取消时执行环节函数，已取消则返回跳过结果。
func (e *Engine) runOrSkip(stage CheckStage, fn func() *StageResult) *StageResult {
	if e.canceled() {
		return e.cancelledStage(stage)
	}
	return fn()
}

// sleepInterrupt 可中断睡眠：取消信号到达时提前返回（用于保活观察窗等长等待）。
func (e *Engine) sleepInterrupt(d time.Duration) {
	if e.ctx == nil {
		time.Sleep(d)
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-e.ctx.Done():
	}
}

// RunContext 执行全链路体检（分段推进），支持外部取消。
// 取消后：当前环节中断、剩余环节跳过并注明原因，结束时发送 BYE 清理会话。
func (e *Engine) RunContext(ctx context.Context) *ReportData {
	e.ctx = ctx
	defer func() { e.ctx = nil }()

	report := &ReportData{
		ReportID:  fmt.Sprintf("GBD-%s-%04d", time.Now().Format("20060102-150405"), time.Now().UnixNano()%10000),
		DeviceID:  e.cfg.DeviceID,
		StartTime: time.Now(),
	}
	defer func() {
		// 体检结束（含取消）时清理点播会话：若点播成功过则发送 BYE 挂断，
		// 防止取消后设备音频/视频通道被持续占用。重复 BYE 设备会回 481/忽略，无害。
		e.mu.Lock()
		inv := e.lastInviteFact
		e.mu.Unlock()
		if inv != nil && inv.StatusCode == 200 && e.role != nil {
			_ = e.role.SendBye(e.cfg.DeviceID, e.selectChannel())
		}
		report.EndTime = time.Now()
		report.TotalDuration = report.EndTime.Sub(report.StartTime)
		report.Score = calculateScore(report)
		report.Passed = report.Score >= 60
		if e.ruleEngine != nil {
			report.RuleCount = e.ruleEngine.RuleCount()
		}
	}()

	// 订阅报警通知：设备上报的 AlarmTime 是链路中唯一的设备时钟来源，
	// 异步收集供时钟环节使用（可注销，防止长驻服务回调无限增长）。
	cancelAlarmSub := e.role.OnAlarm(func(a sip.AlarmFact) {
		if a.AlarmTime == "" {
			return
		}
		cf := sip.CheckClockSync(a.AlarmTime, a.DeviceID)
		if !cf.DeviceTime.IsZero() {
			e.mu.Lock()
			e.clockFact = &cf
			e.mu.Unlock()
		}
	})
	defer cancelAlarmSub()

	// 环节 1：注册
	regResult := e.runOrSkip(StageRegister, e.checkRegister)
	report.Stages = append(report.Stages, *regResult)
	report.AllIssues = append(report.AllIssues, regResult.Issues...)
	if !regResult.Passed {
		// 注册失败，后续所有环节全部跳过（包括 V1.1/V1.2 环节）
		for _, stage := range []CheckStage{
			StageKeepalive, StageCatalog, StageInvite, StageRTP, StageClock,
			StageDeviceInfo, StagePTZ, StageAlarm, StageRecord,
			StageVoice, StageGB2022,
		} {
			report.Stages = append(report.Stages, StageResult{Stage: stage, Skipped: true})
		}
		return report
	}

	// 环节 2：保活
	kaResult := e.runOrSkip(StageKeepalive, e.checkKeepalive)
	report.Stages = append(report.Stages, *kaResult)
	report.AllIssues = append(report.AllIssues, kaResult.Issues...)

	// 环节 3：目录
	if !e.cfg.SkipCatalog {
		catResult := e.runOrSkip(StageCatalog, e.checkCatalog)
		report.Stages = append(report.Stages, *catResult)
		report.AllIssues = append(report.AllIssues, catResult.Issues...)
	} else {
		report.Stages = append(report.Stages, StageResult{Stage: StageCatalog, Skipped: true})
	}

	// 环节 4：点播
	if !e.cfg.SkipInvite {
		invResult := e.runOrSkip(StageInvite, e.checkInvite)
		report.Stages = append(report.Stages, *invResult)
		report.AllIssues = append(report.AllIssues, invResult.Issues...)

		// 环节 5：RTP 媒体流（依赖点播成功）
		if invResult.Passed && !e.cfg.SkipRTP {
			rtpResult := e.runOrSkip(StageRTP, e.checkRTP)
			report.Stages = append(report.Stages, *rtpResult)
			report.AllIssues = append(report.AllIssues, rtpResult.Issues...)
		} else {
			report.Stages = append(report.Stages, StageResult{Stage: StageRTP, Skipped: true})
		}
	} else {
		report.Stages = append(report.Stages, StageResult{Stage: StageInvite, Skipped: true})
		report.Stages = append(report.Stages, StageResult{Stage: StageRTP, Skipped: true})
	}

	// 环节 6：时钟偏差
	if !e.cfg.SkipClock {
		clkResult := e.runOrSkip(StageClock, e.checkClock)
		report.Stages = append(report.Stages, *clkResult)
		report.AllIssues = append(report.AllIssues, clkResult.Issues...)
	} else {
		report.Stages = append(report.Stages, StageResult{Stage: StageClock, Skipped: true})
	}
	// 环节 7：设备信息查询（V1.1）
	if !e.cfg.SkipDeviceInfo {
		diResult := e.runOrSkip(StageDeviceInfo, e.checkDeviceInfo)
		report.Stages = append(report.Stages, *diResult)
		report.AllIssues = append(report.AllIssues, diResult.Issues...)
	} else {
		report.Stages = append(report.Stages, StageResult{Stage: StageDeviceInfo, Skipped: true})
	}

	// 环节 8：PTZ 控制验证（V1.1）
	if !e.cfg.SkipPTZ {
		ptzResult := e.runOrSkip(StagePTZ, e.checkPTZ)
		report.Stages = append(report.Stages, *ptzResult)
		report.AllIssues = append(report.AllIssues, ptzResult.Issues...)
	} else {
		report.Stages = append(report.Stages, StageResult{Stage: StagePTZ, Skipped: true})
	}

	// 环节 9：报警订阅（V1.1）
	if !e.cfg.SkipAlarm {
		almResult := e.runOrSkip(StageAlarm, e.checkAlarm)
		report.Stages = append(report.Stages, *almResult)
		report.AllIssues = append(report.AllIssues, almResult.Issues...)
	} else {
		report.Stages = append(report.Stages, StageResult{Stage: StageAlarm, Skipped: true})
	}

	// 环节 10：录像检索（V1.1）
	if !e.cfg.SkipRecord {
		recResult := e.runOrSkip(StageRecord, e.checkRecord)
		report.Stages = append(report.Stages, *recResult)
		report.AllIssues = append(report.AllIssues, recResult.Issues...)
	} else {
		report.Stages = append(report.Stages, StageResult{Stage: StageRecord, Skipped: true})
	}

	// 环节 11：语音对讲（V1.1）
	if !e.cfg.SkipVoice {
		voiceResult := e.runOrSkip(StageVoice, e.checkVoice)
		report.Stages = append(report.Stages, *voiceResult)
		report.AllIssues = append(report.AllIssues, voiceResult.Issues...)
	} else {
		report.Stages = append(report.Stages, StageResult{Stage: StageVoice, Skipped: true})
	}

	// 环节 12：2022 新标检测（V1.2）
	if !e.cfg.SkipGB2022 {
		gbResult := e.runOrSkip(StageGB2022, e.checkGB2022)
		report.Stages = append(report.Stages, *gbResult)
		report.AllIssues = append(report.AllIssues, gbResult.Issues...)
	} else {
		report.Stages = append(report.Stages, StageResult{Stage: StageGB2022, Skipped: true})
	}

	// 环节 13：级联体检（V1.4）
	if !e.cfg.SkipCascade {
		casResult := e.runOrSkip(StageCascade, e.checkCascade)
		report.Stages = append(report.Stages, *casResult)
		report.AllIssues = append(report.AllIssues, casResult.Issues...)
	} else {
		report.Stages = append(report.Stages, StageResult{Stage: StageCascade, Skipped: true})
	}

	// 证据条数
	if e.role != nil {
		report.EvidenceCount = e.role.Evidence().Count()
	}

	return report
}

// checkRegister 检查注册环节。
func (e *Engine) checkRegister() *StageResult {
	result := &StageResult{
		Stage:     StageRegister,
		StartTime: time.Now(),
	}
	defer func() {
		result.Duration = time.Since(result.StartTime)
	}()

	// 等待注册事实（由外部 simcam 或真机触发）
	// 在体检引擎中，我们检查已有会话
	session, ok := e.role.Session(e.cfg.DeviceID)
	if !ok {
		result.Passed = false
		result.Facts = append(result.Facts, "设备未注册到模拟平台")
		result.Issues = append(result.Issues, sip.Issue{
			RuleID:   "REG-NO-SESSION",
			Category: sip.StageRegister,
			Severity: sip.SeverityBlocking,
			Title:    "设备未注册",
			Explain:  "设备未注册到模拟平台，无法进行后续检测。",
			Advice:   []string{"检查设备 SIP 配置，确认服务器 IP 和端口正确"},
		})
		return result
	}

	result.Passed = true
	result.Facts = append(result.Facts,
		fmt.Sprintf("设备 %s 已注册（算法=%s, Expires=%d, 注册次数=%d）",
			session.DeviceID, session.Algorithm, session.Expires, session.RegisterCount))

	// 规则引擎匹配（ARCH-01）：接入 YAML 中 register 分类规则，
	// 让 rules.yaml 的调整对注册环节真实生效
	if e.ruleEngine != nil {
		regFact := sip.RegisterFact{
			Kind:          "registered",
			DeviceID:      session.DeviceID,
			Algorithm:     session.Algorithm,
			DeclaredAlg:   session.Algorithm,
			Expires:       session.Expires,
			DeviceIDValid: session.DeviceID != "",
			TS:            time.Now(),
		}
		result.Issues = append(result.Issues, e.ruleEngine.EvaluateRegister(regFact)...)
	}

	// 如果有证据，收集
	if e.role.Evidence() != nil {
		for _, ev := range e.role.Evidence().All() {
			if ev.CallID != "" {
				result.Evidence = append(result.Evidence, ev)
			}
		}
	}

	return result
}

// checkKeepalive 检查保活环节。
func (e *Engine) checkKeepalive() *StageResult {
	result := &StageResult{
		Stage:     StageKeepalive,
		StartTime: time.Now(),
	}
	defer func() {
		result.Duration = time.Since(result.StartTime)
	}()

	session, ok := e.role.Session(e.cfg.DeviceID)
	if !ok {
		result.Passed = false
		return result
	}

	if session.KeepaliveCount == 0 {
		// 保活观察窗：国标设备心跳周期默认 60s，注册后立即检查会把
		// "心跳还没到点" 误报为 "未收到心跳"。等待观察窗后复查。
		window := e.cfg.KeepaliveWindow
		if window == 0 {
			window = 8 * time.Second
		}
		if window > 0 {
			result.Facts = append(result.Facts, fmt.Sprintf("等待心跳观察窗 %s ...", window))
			e.sleepInterrupt(window)
			if s, ok2 := e.role.Session(e.cfg.DeviceID); ok2 {
				session = s
			}
		}
	}

	if session.KeepaliveCount == 0 {
		result.Passed = false
		result.Facts = append(result.Facts, "未收到心跳")
		result.Issues = append(result.Issues, sip.Issue{
			RuleID:   "KA-NO-HEARTBEAT",
			Category: sip.StageKeepalive,
			Severity: sip.SeverityWarning,
			Title:    "未收到设备心跳",
			Explain:  fmt.Sprintf("设备注册成功但观察窗（%s）内未收到心跳。国标要求设备注册后定期发送 Keepalive；若设备心跳周期大于观察窗，可忽略本条。", e.keepaliveWindow()),
			Advice:   []string{"检查设备心跳周期配置", "确认设备心跳功能已启用", "如设备心跳周期大于 60s，建议核对平台侧心跳超时时间"},
		})
		// 规则引擎匹配（ARCH-01）：keepalive 分类规则
		if e.ruleEngine != nil {
			result.Issues = append(result.Issues, e.ruleEngine.EvaluateKeepalive(sip.KeepaliveFact{
				DeviceID: session.DeviceID,
				OK:       false,
				TS:       time.Now(),
			})...)
		}
		return result
	}

	result.Passed = true
	result.Facts = append(result.Facts,
		fmt.Sprintf("心跳次数=%d, 最后心跳=%s",
			session.KeepaliveCount, session.LastKeepaliveAt.Format("15:04:05")))
	return result
}

// keepaliveWindow 返回保活观察窗配置（含默认值）。
func (e *Engine) keepaliveWindow() time.Duration {
	if e.cfg.KeepaliveWindow == 0 {
		return 8 * time.Second
	}
	return e.cfg.KeepaliveWindow
}

// checkCatalog 检查目录环节。
func (e *Engine) checkCatalog() *StageResult {
	result := &StageResult{
		Stage:     StageCatalog,
		StartTime: time.Now(),
	}
	defer func() {
		result.Duration = time.Since(result.StartTime)
	}()

	timeout := e.cfg.CatalogTimeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}

	// 发送目录查询（注册可注销回调，防止长驻服务回调无限增长）
	catalogCh := make(chan sip.CatalogFact, 1)
	cancelCatalog := e.role.OnCatalog(func(f sip.CatalogFact) {
		if f.DeviceID == e.cfg.DeviceID {
			select {
			case catalogCh <- f:
			default:
			}
		}
	})
	defer cancelCatalog()

	if err := e.role.QueryCatalog(e.cfg.DeviceID); err != nil {
		result.Passed = false
		result.Facts = append(result.Facts, "发送目录查询失败: "+err.Error())
		return result
	}

	select {
	case fact := <-catalogCh:
		sumNum := 0
		if fact.SumNum != "" {
			if n, err := strconv.Atoi(fact.SumNum); err == nil {
				sumNum = n
			}
		}
		// 记录通道列表（PROTO-04）：后续点播/PTZ/录像检索优先使用 131 视频通道
		e.catalogSnap.Store(&fact.Items)

		result.Facts = append(result.Facts, fmt.Sprintf("目录查询返回 %d 个通道（设备自报 SumNum=%s）", len(fact.Items), fact.SumNum))
		if e.ruleEngine != nil {
			result.Issues = append(result.Issues, e.ruleEngine.EvaluateCatalog(fact)...)
		}
		// 逐条校验通道编码
		for _, item := range fact.Items {
			devs := sip.CatalogItemValidations(item)
			for _, d := range devs {
				result.Facts = append(result.Facts, d.Detail)
			}
		}
		result.Passed = len(fact.Items) > 0 && fact.ErrCode == ""
		if len(fact.Items) == 0 {
			title := "目录为空"
			explain := "设备返回的目录为空，可能未配置通道或目录推送未开启。"
			if sumNum > 0 {
				// 设备声称有 N 个通道但应答里一个 <Item> 都没有：
				// 通道存在，但编码不合规被平台过滤，或分包/SN 配对异常。
				title = "目录条目缺失（SumNum 不符）"
				explain = fmt.Sprintf("设备自报共有 %d 个通道，但目录应答中未携带任何 <Item> 条目。常见原因：通道编码 ID 不合规（非 20 位/类型码错误）被平台过滤；目录分包后剩余分片未送达；应答 SN 与查询 SN 未配对。", sumNum)
			}
			result.Issues = append(result.Issues, sip.Issue{
				RuleID:   "CAT-NO-ITEMS",
				Category: sip.StageCatalog,
				Severity: sip.SeverityBlocking,
				Title:    title,
				Explain:  explain,
				Advice:   []string{"逐条核对 NVR 上通道的国标编码（20 位、类型码 131/132 等）", "检查 NVR 视频通道共享/目录推送设置", "增大目录分包间隔或检查网络丢包（UDP 信令）"},
			})
		}
	case <-e.ctxDone():
		result.Passed = false
		result.Facts = append(result.Facts, "目录查询被用户取消")
		return e.cancelledStage(StageCatalog)
	case <-time.After(timeout):
		result.Passed = false
		result.Facts = append(result.Facts, fmt.Sprintf("目录查询超时（%s）", timeout))
		result.Issues = append(result.Issues, sip.Issue{
			RuleID:   "CAT-TIMEOUT",
			Category: sip.StageCatalog,
			Severity: sip.SeverityBlocking,
			Title:    "目录查询超时",
			Explain:  "设备未在规定时间内响应目录查询。",
			Advice:   []string{"检查设备是否支持 Catalog 查询", "确认设备目录推送功能已开启"},
		})
	}

	return result
}

// checkInvite 检查点播环节。
func (e *Engine) checkInvite() *StageResult {
	result := &StageResult{
		Stage:     StageInvite,
		StartTime: time.Now(),
	}
	defer func() {
		result.Duration = time.Since(result.StartTime)
	}()

	// 生成 SSRC（10 位数字，前 1 位 0=实时）
	ssrc := "0" + fmt.Sprintf("%09d", time.Now().UnixNano()%1000000000)

	// 在发送 INVITE 前先启动 RTP 接收器。
	// 端口由操作系统分配（bind :0）：随机端口在批量体检/与其他服务冲突时
	// 绑定失败会导致设备向死端口推流，产出误导性的“无 RTP 流”结论。
	e.rtpReceiver = sip.NewRTPReceiver(0)
	if err := e.rtpReceiver.Start(); err != nil {
		result.Passed = false
		result.Facts = append(result.Facts, "RTP 接收器启动失败（本机端口被占用或被安全软件拦截）: "+err.Error())
		result.Issues = append(result.Issues, sip.Issue{
			RuleID:   "RTP-NO-RECEIVER",
			Category: sip.StageRTP,
			Severity: sip.SeverityBlocking,
			Title:    "本机 RTP 接收端口绑定失败",
			Explain:  "无法在本机绑定 RTP 接收端口，诊断端自身环境问题，与摄像头无关。",
			Advice:   []string{"检查本机防火墙/安全软件是否拦截 UDP 端口", "确认本机端口资源未被耗尽"},
		})
		return result
	}
	mediaPort := e.rtpReceiver.LocalPort()
	result.Facts = append(result.Facts, fmt.Sprintf("RTP 接收器已启动，监听端口 %d", mediaPort))

	// PS 流解析（阶段二画质诊断）：接收到的每个 RTP 包喂给媒体分析器，
	// 供 checkRTP 输出流类型/I 帧统计，支撑黑屏/花屏定位
	e.rtpReceiver.OnPacket(func(pkt *sip.RTPPacket) {
		e.mediaAnalyzer.AnalyzeRTP(pkt.Payload, pkt.Timestamp)
	})

	// 点播目标通道（PROTO-04）：NVR 优先使用目录发现的 131 视频通道
	channelID := e.selectChannel()
	if channelID != e.cfg.DeviceID {
		result.Facts = append(result.Facts, fmt.Sprintf("点播通道: %s（来自目录查询，NVR 多通道设备）", channelID))
	}

	resp, err := e.role.SendInvite(e.cfg.DeviceID, channelID, mediaPort, ssrc)
	if err != nil {
		result.Passed = false
		result.Facts = append(result.Facts, "INVITE 发送失败: "+err.Error())
		if e.rtpReceiver != nil {
			e.rtpReceiver.Stop()
		}
		return result
	}

	if resp.StatusCode != 200 {
		result.Passed = false
		result.Facts = append(result.Facts, fmt.Sprintf("INVITE 被拒绝: %d %s", resp.StatusCode, resp.ReasonPhrase))
		result.Issues = append(result.Issues, sip.Issue{
			RuleID:   "INV-REJECTED",
			Category: sip.StageInvite,
			Severity: sip.SeverityBlocking,
			Title:    fmt.Sprintf("INVITE 被拒绝（%d）", resp.StatusCode),
			Explain:  fmt.Sprintf("设备拒绝了点播请求，状态码 %d。", resp.StatusCode),
			Advice:   []string{"检查设备是否支持该通道的点播", "确认设备资源是否充足"},
		})
		if e.rtpReceiver != nil {
			e.rtpReceiver.Stop()
		}
		return result
	}

	// 解析 SDP
	fact := sip.InviteFactFromResponse(resp, channelID)
	e.mu.Lock()
	e.lastInviteFact = &fact
	e.lastInviteSDP = fact.SDP
	e.mu.Unlock()
	if fact.SDP != nil {
		result.Facts = append(result.Facts,
			fmt.Sprintf("SDP: 媒体=%s, 端口=%d, SSRC=%s, IP=%s",
				fact.SDP.MediaType, fact.SDP.Port, fact.SDP.SSRC, fact.SDP.IPAddress))
	}

	// SDP 校验
	if fact.SDP != nil {
		devs := sip.SDPValidations(fact.SDP)
		if e.ruleEngine != nil {
			result.Issues = append(result.Issues, e.ruleEngine.EvaluateSDP(devs, fact.SDP)...)
		}
		// 点播环节通过条件：收到 200 OK 且 SDP 有效（有端口、有 SSRC、有媒体类型）
		// 私网 IP 只产生警告 issue，不阻断点播通过
		result.Passed = fact.SDP.Port > 0 && fact.SDP.SSRC != "" && fact.SDP.MediaType != ""
	} else {
		result.Passed = false
		result.Issues = append(result.Issues, sip.Issue{
			RuleID:   "INV-NO-SDP",
			Category: sip.StageInvite,
			Severity: sip.SeverityBlocking,
			Title:    "200 OK 缺少 SDP",
			Explain:  "设备返回了 200 OK 但未包含 SDP 报文体，平台无法获取媒体流信息。",
			Advice:   []string{"检查设备 SDP 构造是否正确"},
		})
	}

	// 触发 INVITE 事实回调
	e.role.FireInviteFact(fact)

	return result
}

// checkRTP 检查 RTP 媒体流环节。
func (e *Engine) checkRTP() *StageResult {
	result := &StageResult{
		Stage:     StageRTP,
		StartTime: time.Now(),
	}
	defer func() {
		result.Duration = time.Since(result.StartTime)
		if e.rtpReceiver != nil {
			e.rtpReceiver.Stop()
		}
		// 无论成败，挂断点播会话：不发送 BYE 设备会持续推流，
		// 占用编码资源，并导致重复体检因并发流数耗尽被拒（486）产生假故障。
		// BYE 发往点播时使用的通道（PROTO-04）。
		// 注意：selectChannel 内部持锁，不可在外层持锁调用（避免死锁）。
		inv := e.lastInviteFact
		channelID := e.selectChannel()
		if inv != nil && inv.StatusCode == 200 {
			if err := e.role.SendBye(e.cfg.DeviceID, channelID); err == nil {
				result.Facts = append(result.Facts, "已发送 BYE 结束点播会话")
			}
		}
	}()

	rtpDuration := e.cfg.RTPDuration
	if rtpDuration == 0 {
		rtpDuration = 5 * time.Second
	}

	result.Facts = append(result.Facts, fmt.Sprintf("RTP 接收持续时间: %s", rtpDuration))

	if e.rtpReceiver == nil {
		result.Passed = false
		result.Facts = append(result.Facts, "RTP 接收器未启动")
		result.Issues = append(result.Issues, sip.Issue{
			RuleID:   "RTP-NO-RECEIVER",
			Category: sip.StageRTP,
			Severity: sip.SeverityBlocking,
			Title:    "RTP 接收器未启动",
			Explain:  "RTP 接收器未能在 INVITE 环节启动，无法接收媒体流。",
			Advice:   []string{"检查 INVITE 环节是否成功", "确认媒体端口未被占用"},
		})
		return result
	}

	// 等待 RTP 流到达（可被取消中断）
	e.sleepInterrupt(rtpDuration)

	stats := e.rtpReceiver.Stats()
	if stats == nil || stats.TotalPackets == 0 {
		result.Passed = false
		result.Facts = append(result.Facts, "未收到任何 RTP 包")
		result.Issues = append(result.Issues, sip.Issue{
			RuleID:   "RTP-003-NO-STREAM",
			Category: sip.StageRTP,
			Severity: sip.SeverityBlocking,
			Title:    "INVITE 200 OK 但未收到 RTP 流",
			Explain:  "设备返回了 200 OK 但平台未收到任何 RTP 包。常见原因：SDP 中媒体地址/端口不可达、设备发送方向错误、防火墙拦截了 RTP 端口范围。",
			Advice:   []string{"检查 SDP 中的 IP 和端口是否可达", "确认防火墙放行了 RTP 端口范围（通常 10000-60000 UDP）", "检查设备是否正在推流"},
		})
		return result
	}

	// 分析 RTP 流
	analysis := sip.AnalyzeRTPStream(stats)
	result.Facts = append(result.Facts, sip.RTPToText(analysis))
	result.Facts = append(result.Facts, fmt.Sprintf("总包数: %d, 丢包: %d (%.1f%%), 码率: %.0f kbps",
		stats.TotalPackets, stats.LostPackets, analysis.LossRate, stats.AvgBitRate))

	// 规则引擎匹配
	if e.ruleEngine != nil {
		result.Issues = append(result.Issues, e.ruleEngine.EvaluateRTP(analysis)...)
	}

	// PS 流解析（画质诊断）：从 RTP 载荷提取流类型与关键帧统计，
	// 定位"有流但黑屏/花屏/卡顿"类问题
	psReport := e.mediaAnalyzer.Report()
	if psReport.VideoCodec != "" {
		result.Facts = append(result.Facts, fmt.Sprintf("媒体编码: 视频=%s", psReport.VideoCodec))
	}
	if psReport.AudioCodec != "" {
		result.Facts = append(result.Facts, fmt.Sprintf("音频=%s", psReport.AudioCodec))
	}
	if psReport.HasMeaningfulVideo() && psReport.HasVideo {
		if psReport.IFrames == 0 {
			result.Passed = false
			result.Facts = append(result.Facts, fmt.Sprintf("采集窗口内 %d 包中未检出任何 I 帧（IDR）", psReport.PacketsAnalyzed))
			result.Issues = append(result.Issues, sip.Issue{
				RuleID:   "VID-001-NO-IFRAME",
				Category: sip.StageRTP,
				Severity: sip.SeverityWarning,
				Title:    "未检出关键帧（I 帧），疑似黑屏或编码异常",
				Explain:  fmt.Sprintf("收到 %d 个 RTP 包且能解析出 %s 流，但未检出任何 I 帧（IDR）。播放端必须收到 I 帧才能起播渲染，无 I 帧表现为黑屏或一直缓冲。", psReport.PacketsAnalyzed, psReport.VideoCodec),
				Advice:   []string{"用播放器直接拉流确认画面", "检查设备编码参数（GOP 过大或编码异常）", "确认设备未关闭视频输出通道"},
			})
		} else {
			result.Facts = append(result.Facts, fmt.Sprintf("检出 %d 个 I 帧（IDR），最大间隔 %.1f 秒", psReport.IFrames, psReport.MaxIFrameGapSec))
			if psReport.MaxIFrameGapSec > 10 {
				result.Issues = append(result.Issues, sip.Issue{
					RuleID:   "VID-002-IFRAME-GAP",
					Category: sip.StageRTP,
					Severity: sip.SeverityWarning,
					Title:    fmt.Sprintf("I 帧间隔过大（%.1f 秒），画面卡顿/起播慢", psReport.MaxIFrameGapSec),
					Explain:  fmt.Sprintf("相邻 I 帧最大间隔 %.1f 秒。GOP 过大导致起播等待长、拖动卡顿、丢包后画面长时间花屏。国标常见 GOP 为 2-4 秒。", psReport.MaxIFrameGapSec),
					Advice:   []string{"调小设备 GOP/关键帧间隔配置", "确认网络无突发丢包掩盖了正常 I 帧节奏"},
				})
			}
		}
	} else if psReport.HasMeaningfulVideo() && psReport.VideoCodec == "" {
		result.Facts = append(result.Facts, "RTP 载荷中未识别到 PS 流（未找到 PS Pack/PSM 结构），可能为裸 ES 或非国标封装")
		result.Issues = append(result.Issues, sip.Issue{
			RuleID:   "VID-003-NOT-PS",
			Category: sip.StageRTP,
			Severity: sip.SeverityAdvice,
			Title:    "RTP 载荷未识别出 PS 流结构",
			Explain:  "RTP 包数量与码率正常，但载荷中未发现 MPEG-PS 的 Pack 头（00 00 01 BA）或流映射表（PSM）。部分设备使用裸 ES 或私有封装，解码器需适配。",
			Advice:   []string{"用 Wireshark 检查 RTP 载荷首字节是否为 00 00 01 BA", "确认设备封装类型（PS/裸流）并在播放端适配"},
		})
	}

	// 判定通过条件（收紧：仅收到少量包或码率异常低的流不能算“媒体流正常”）
	if stats.TotalPackets < 20 {
		result.Passed = false
		result.Facts = append(result.Facts, fmt.Sprintf("仅收到 %d 个 RTP 包，不足以确认媒体流正常", stats.TotalPackets))
		result.Issues = append(result.Issues, sip.Issue{
			RuleID:   "RTP-006-SPARSE",
			Category: sip.StageRTP,
			Severity: sip.SeverityBlocking,
			Title:    "RTP 包数过少，疑似空流/黑屏",
			Explain:  fmt.Sprintf("设备有推流动作但包数极少（%d 包），可能为空流、黑屏或码流异常。", stats.TotalPackets),
			Advice:   []string{"确认摄像机镜头未被遮挡、画面非纯黑", "检查设备码流参数配置", "用播放器直接拉流验证画面"},
		})
		return result
	}
	if !analysis.BitRateOK {
		result.Passed = false
		result.Facts = append(result.Facts, fmt.Sprintf("平均码率 %.0f kbps 低于 64 kbps，疑似空流", stats.AvgBitRate))
		result.Issues = append(result.Issues, sip.Issue{
			RuleID:   "RTP-007-LOW-BITRATE",
			Category: sip.StageRTP,
			Severity: sip.SeverityBlocking,
			Title:    "媒体流码率异常过低",
			Explain:  fmt.Sprintf("收到 RTP 流但平均码率仅 %.0f kbps，正常视频流至少 64 kbps 以上，可能为空流或黑屏。", stats.AvgBitRate),
			Advice:   []string{"确认摄像机画面非纯黑/遮挡", "检查设备码率配置"},
		})
		return result
	}
	result.Passed = !analysis.IsScreenCorrupt

	return result
}

// checkClock 检查时钟偏差环节。
// 国标链路本身没有“查询设备当前时间”的指令；设备时间只能从其主动上报的
// 通知（如报警 AlarmTime）中获取。若本此体检期间设备未上报时间，本环节
// 诚实标记为“无法检测”，绝不产出假通过/假失败。
func (e *Engine) checkClock() *StageResult {
	result := &StageResult{
		Stage:     StageClock,
		StartTime: time.Now(),
	}
	defer func() {
		result.Duration = time.Since(result.StartTime)
	}()

	e.mu.Lock()
	cf := e.clockFact
	e.mu.Unlock()

	if cf == nil || cf.DeviceTime.IsZero() {
		result.Skipped = true
		result.Facts = append(result.Facts, "本链路未获取到设备上报的时间字段（国标无时间查询指令），无法自动校验时钟")
		result.Facts = append(result.Facts, "建议：在设备上配置 NTP 服务器并人工核对时间；如设备支持报警上报，可触发一次报警后重新体检")
		return result
	}

	result.Facts = append(result.Facts,
		fmt.Sprintf("设备上报时间=%s，平台时间=%s",
			cf.DeviceTime.Format("2006-01-02 15:04:05"),
			cf.PlatformTime.Format("2006-01-02 15:04:05")))
	result.Facts = append(result.Facts, sip.ClockOffsetConclusions(cf.Offset)...)

	abs := cf.Offset
	if abs < 0 {
		abs = -abs
	}
	// 规则引擎匹配（ARCH-01）：clock 分类规则
	if e.ruleEngine != nil {
		result.Issues = append(result.Issues, e.ruleEngine.EvaluateClock(*cf)...)
	}
	if abs > 300*time.Second {
		result.Passed = false
		result.Issues = append(result.Issues, sip.Issue{
			RuleID:   "CLK-001-LARGE-OFFSET",
			Category: sip.StageClock,
			Severity: sip.SeverityWarning,
			Title:    "设备时钟偏差过大",
			Explain:  fmt.Sprintf("设备上报时间与平台时间偏差 %s，超过国标 300s 要求，可能导致注册异常/录像时间错乱", cf.Offset),
			Advice:   []string{"在设备上配置 NTP 服务器", "手动校准设备时间"},
		})
	} else {
		result.Passed = true
	}
	return result
}

// checkDeviceInfo 检查设备信息查询环节（V1.1）。
func (e *Engine) checkDeviceInfo() *StageResult {
	result := &StageResult{
		Stage:     StageDeviceInfo,
		StartTime: time.Now(),
	}
	defer func() {
		result.Duration = time.Since(result.StartTime)
	}()

	timeout := 10 * time.Second
	diCh := make(chan sip.DeviceInfoFact, 1)
	cancelDI := e.role.OnDeviceInfo(func(f sip.DeviceInfoFact) {
		if f.DeviceID == e.cfg.DeviceID {
			select {
			case diCh <- f:
			default:
			}
		}
	})
	defer cancelDI()

	if err := e.role.QueryDeviceInfo(e.cfg.DeviceID); err != nil {
		result.Passed = false
		result.Facts = append(result.Facts, "发送 DeviceInfo 查询失败: "+err.Error())
		result.Issues = append(result.Issues, sip.Issue{
			RuleID:   "DEV-NO-QUERY",
			Category: sip.StageDeviceInfo,
			Severity: sip.SeverityWarning,
			Title:    "DeviceInfo 查询发送失败",
			Explain:  fmt.Sprintf("发送 DeviceInfo 查询报文失败: %s", err.Error()),
			Advice:   []string{"确认设备已注册", "检查传输层连接"},
		})
		return result
	}

	select {
	case fact := <-diCh:
		result.Facts = append(result.Facts,
			fmt.Sprintf("厂商=%s, 型号=%s, 固件=%s", fact.Manufacturer, fact.Model, fact.Firmware))
		if fact.Manufacturer == "" && fact.Model == "" {
			result.Passed = false
			result.Issues = append(result.Issues, sip.Issue{
				RuleID:   "DEV-001-NO-RESPONSE",
				Category: sip.StageDeviceInfo,
				Severity: sip.SeverityWarning,
				Title:    "DeviceInfo 应答内容为空",
				Explain:  "设备返回了 DeviceInfo 应答但关键字段（厂商、型号）为空。",
				Advice:   []string{"检查设备固件是否支持 DeviceInfo 查询", "确认设备能力集"},
			})
		} else {
			result.Passed = true
		}
	case <-e.ctxDone():
		result.Passed = false
		result.Facts = append(result.Facts, "DeviceInfo 查询被用户取消")
		return e.cancelledStage(StageDeviceInfo)
	case <-time.After(timeout):
		result.Passed = false
		result.Facts = append(result.Facts, fmt.Sprintf("DeviceInfo 查询超时（%s）", timeout))
		result.Issues = append(result.Issues, sip.Issue{
			RuleID:   "DEV-001-NO-RESPONSE",
			Category: sip.StageDeviceInfo,
			Severity: sip.SeverityWarning,
			Title:    "DeviceInfo 查询无应答",
			Explain:  "设备未在规定时间内响应 DeviceInfo 查询。部分老设备不支持该查询类型。",
			Advice:   []string{"检查设备固件版本是否支持 DeviceInfo 查询", "确认设备能力集是否包含该功能"},
		})
	}

	return result
}

// checkPTZ 检查 PTZ 控制环节（V1.1）。
func (e *Engine) checkPTZ() *StageResult {
	result := &StageResult{
		Stage:     StagePTZ,
		StartTime: time.Now(),
	}
	defer func() {
		result.Duration = time.Since(result.StartTime)
	}()

	// 发送一个安全的无操作 PTZ 指令（停止指令，不会实际改变云台状态），
	// 并等待设备 200 OK：设备对 DeviceControl MESSAGE 的应答是 PTZ 通道
	// 是否可达/被接受的唯一权威证据，仅看“报文已发出”会产出假通过。
	// 停止指令 = A50F01 00 00 00 00 + 校验字节。校验字节 = 前 7 字节之和
	// 低 8 位 = (0xA5+0x0F+0x01)&0xFF = 0xB5。
	// 此前硬编码写错为 0xB1（PROTO-01），严格遵循国标校验的真机球机
	// 会直接丢弃该指令，造成 PTZ 检测大量假失败。
	ptzCmd := sip.BuildPTZCommand(0x01, 0x00, 0, 0, 0) // → A50F0100000000B5

	// 点播目标通道：优先使用目录查询发现的 131 视频通道（NVR 多通道，
	// PROTO-04：全程误用 DeviceID 会导致点播/PTZ/录像检索必败）
	channelID := e.selectChannel()

	resp, err := e.role.PTZControlWait(e.cfg.DeviceID, channelID, ptzCmd, 5*time.Second)
	if err != nil {
		result.Passed = false
		result.Facts = append(result.Facts, "PTZ 控制未收到设备应答: "+err.Error())
		result.Issues = append(result.Issues, sip.Issue{
			RuleID:   "PTZ-001-NO-RESPONSE",
			Category: sip.StagePTZ,
			Severity: sip.SeverityWarning,
			Title:    "PTZ 指令无应答",
			Explain:  "发送 PTZ 控制指令后设备未在 5 秒内回 200 OK。固定枪机不支持云台属正常现象；球机/半球机不应出现。",
			Advice:   []string{"确认设备是否为云台设备（固定枪机不支持 PTZ 属正常）", "检查设备 PTZ 功能是否启用"},
		})
		return result
	}
	if resp.StatusCode != 200 {
		result.Passed = false
		result.Facts = append(result.Facts, fmt.Sprintf("PTZ 指令被拒绝: %d %s", resp.StatusCode, resp.ReasonPhrase))
		result.Issues = append(result.Issues, sip.Issue{
			RuleID:   "PTZ-002-REJECTED",
			Category: sip.StagePTZ,
			Severity: sip.SeverityWarning,
			Title:    fmt.Sprintf("PTZ 指令被拒绝（%d）", resp.StatusCode),
			Explain:  "设备明确拒绝了 PTZ 控制指令。",
			Advice:   []string{"确认设备是否为云台设备", "检查设备 PTZ 权限配置"},
		})
		return result
	}

	result.Passed = true
	result.Facts = append(result.Facts, fmt.Sprintf("PTZ 控制指令已发送并获设备确认: %s", ptzCmd))

	return result
}

// checkAlarm 检查报警订阅环节（V1.1）。
func (e *Engine) checkAlarm() *StageResult {
	result := &StageResult{
		Stage:     StageAlarm,
		StartTime: time.Now(),
	}
	defer func() {
		result.Duration = time.Since(result.StartTime)
	}()

	// 等待设备对订阅请求的 200 OK：订阅被接受才算建立。
	resp, err := e.role.SubscribeAlarmWait(e.cfg.DeviceID, 60, 5*time.Second)
	if err != nil {
		result.Passed = false
		result.Facts = append(result.Facts, "报警订阅未收到设备应答: "+err.Error())
		result.Issues = append(result.Issues, sip.Issue{
			RuleID:   "ALM-001-SUBSCRIBE-FAIL",
			Category: sip.StageAlarm,
			Severity: sip.SeverityWarning,
			Title:    "报警订阅无应答",
			Explain:  "发送报警订阅后设备未在 5 秒内回 200 OK，订阅未建立，平台可能收不到报警事件。",
			Advice:   []string{"检查设备报警订阅/事件上报功能是否启用", "部分老设备不支持报警订阅"},
		})
		return result
	}
	if resp.StatusCode != 200 {
		result.Passed = false
		result.Facts = append(result.Facts, fmt.Sprintf("报警订阅被拒绝: %d %s", resp.StatusCode, resp.ReasonPhrase))
		result.Issues = append(result.Issues, sip.Issue{
			RuleID:   "ALM-002-REJECTED",
			Category: sip.StageAlarm,
			Severity: sip.SeverityWarning,
			Title:    fmt.Sprintf("报警订阅被拒绝（%d）", resp.StatusCode),
			Explain:  "设备明确拒绝了报警订阅请求。",
			Advice:   []string{"检查设备报警订阅功能配置"},
		})
		return result
	}

	result.Passed = true
	result.Facts = append(result.Facts, "报警订阅请求已发送并获设备确认（Expires=60s）")

	return result
}

// checkRecord 检查录像检索环节（V1.1）。
func (e *Engine) checkRecord() *StageResult {
	result := &StageResult{
		Stage:     StageRecord,
		StartTime: time.Now(),
	}
	defer func() {
		result.Duration = time.Since(result.StartTime)
	}()

	timeout := 10 * time.Second
	recCh := make(chan sip.RecordInfoFact, 1)
	cancelRec := e.role.OnRecordInfo(func(f sip.RecordInfoFact) {
		if f.DeviceID == e.cfg.DeviceID {
			select {
			case recCh <- f:
			default:
			}
		}
	})
	defer cancelRec()

	// 查询最近 24 小时的录像
	endTime := time.Now().Format("2006-01-02 15:04:05")
	startTime := time.Now().Add(-24 * time.Hour).Format("2006-01-02 15:04:05")
	if err := e.role.QueryRecordInfo(e.cfg.DeviceID, startTime, endTime); err != nil {
		result.Passed = false
		result.Facts = append(result.Facts, "录像检索发送失败: "+err.Error())
		result.Issues = append(result.Issues, sip.Issue{
			RuleID:   "REC-001-NO-QUERY",
			Category: sip.StageRecord,
			Severity: sip.SeverityAdvice,
			Title:    "录像检索发送失败",
			Explain:  fmt.Sprintf("发送录像检索报文失败: %s", err.Error()),
			Advice:   []string{"确认设备已注册", "检查传输层连接"},
		})
		return result
	}

	select {
	case fact := <-recCh:
		result.Facts = append(result.Facts, fmt.Sprintf("录像检索返回 %d 条记录", len(fact.Items)))
		if len(fact.Items) == 0 {
			result.Passed = true // 无录像不算失败
			result.Issues = append(result.Issues, sip.Issue{
				RuleID:   "REC-001-NO-RECORD",
				Category: sip.StageRecord,
				Severity: sip.SeverityAdvice,
				Title:    "录像检索无结果",
				Explain:  "在指定时间范围内未检索到录像。可能是设备未开启录像，或时间范围选择错误。",
				Advice:   []string{"确认设备录像计划配置", "检查检索时间范围是否包含录像时间段", "确认设备存储介质正常"},
			})
		} else {
			result.Passed = true
			// 回放全链路校验（REC-002）：检索到录像后发起回放 INVITE → RTP → BYE
			e.playbackCheck(result, fact.Items)
		}
	case <-e.ctxDone():
		result.Passed = false
		result.Facts = append(result.Facts, "录像检索被用户取消")
		return e.cancelledStage(StageRecord)
	case <-time.After(timeout):
		result.Passed = false
		result.Facts = append(result.Facts, fmt.Sprintf("录像检索超时（%s）", timeout))
		result.Issues = append(result.Issues, sip.Issue{
			RuleID:   "REC-001-TIMEOUT",
			Category: sip.StageRecord,
			Severity: sip.SeverityWarning,
			Title:    "录像检索超时",
			Explain:  "设备未在规定时间内响应录像检索查询。",
			Advice:   []string{"检查设备是否支持 RecordInfo 查询", "确认设备录像功能已开启"},
		})
	}

	return result
}

// checkCascade 级联体检环节（环节 13，V1.4）。
// 模拟一个下级平台（虚拟编码：设备编码类型位改为 200）注册到本模拟上级，
// 校验级联三大能力：注册（Digest 鉴权）→ 心跳 → 目录查询透传。
// 结束后自动注销并关闭虚拟下级，不占用设备编码会话。
func (e *Engine) checkCascade() *StageResult {
	result := &StageResult{
		Stage:     StageCascade,
		StartTime: time.Now(),
	}
	defer func() {
		result.Duration = time.Since(result.StartTime)
	}()

	if len(e.cfg.DeviceID) != 20 {
		result.Passed = false
		result.Facts = append(result.Facts, "设备编码非法（非 20 位），级联体检跳过")
		return result
	}
	// 虚拟下级平台编码：类型位（第 11-13 位）改为 200
	virtualID := e.cfg.DeviceID[:10] + "200" + e.cfg.DeviceID[13:]

	// 密码优先用体检配置，未配置时回落到模拟平台的鉴权密码
	// （Web/默认场景 CheckConfig.Password 为空，虚拟下级需以平台密码通过 Digest）
	password := e.cfg.Password
	if password == "" {
		password = e.role.Password()
	}

	cam := sip.NewCameraSideRole(sip.CameraConfig{
		ServerAddr: fmt.Sprintf("127.0.0.1:%d", e.role.LocalPort()),
		ServerID:   e.role.ServerID(),
		DeviceID:   virtualID,
		Password:   password,
		Transport:  "udp",
		Timeout:    5 * time.Second,
	})
	defer cam.Close()

	// 启动入站监听器：自动应答上级发来的目录/设备信息查询（否则目录查询超时）
	if ln := cam.StartListener(); ln != nil {
		defer ln.Stop()
	}

	registerOK := false
	// 1. 级联注册（Digest 鉴权由 CameraSideRole 内部完成 401 重试）
	resp, _, err := cam.Register()
	if err != nil {
		result.Issues = append(result.Issues, sip.Issue{
			RuleID:   "CAS-001-REG-FAIL",
			Category: sip.StageCascade,
			Severity: sip.SeverityBlocking,
			Title:    "级联注册失败",
			Explain:  fmt.Sprintf("虚拟下级平台 %s 注册到模拟上级失败: %s", virtualID, err.Error()),
			Advice:   []string{"检查模拟平台是否正常运行", "确认本机回环未被安全软件拦截"},
		})
		result.Facts = append(result.Facts, "级联注册失败: "+err.Error())
		return result
	}
	if resp.StatusCode != 200 {
		result.Issues = append(result.Issues, sip.Issue{
			RuleID:   "CAS-001-REG-REJECT",
			Category: sip.StageCascade,
			Severity: sip.SeverityBlocking,
			Title:    fmt.Sprintf("级联注册被拒绝（%d）", resp.StatusCode),
			Explain:  fmt.Sprintf("模拟上级对虚拟下级平台 %s 的注册返回 %d。", virtualID, resp.StatusCode),
			Advice:   []string{"检查模拟平台鉴权配置", "确认设备编码区域码与平台匹配"},
		})
		result.Facts = append(result.Facts, fmt.Sprintf("级联注册被拒绝（%d）", resp.StatusCode))
		return result
	}
	registerOK = true
	result.Facts = append(result.Facts, fmt.Sprintf("虚拟下级平台 %s 注册成功", virtualID))

	// 2. 级联心跳
	ka, err := cam.Keepalive(1)
	if err == nil && ka.StatusCode == 200 {
		result.Facts = append(result.Facts, "级联心跳正常（200 OK）")
	} else {
		result.Issues = append(result.Issues, sip.Issue{
			RuleID:   "CAS-002-KA-FAIL",
			Category: sip.StageCascade,
			Severity: sip.SeverityWarning,
			Title:    "级联心跳异常",
			Explain:  "下级平台注册成功但心跳未得到正常应答。上级平台可能未维护会话状态。",
			Advice:   []string{"检查上级平台心跳处理逻辑", "确认注册 Expires 与心跳周期匹配"},
		})
	}

	// 3. 目录查询透传（模拟上级查询虚拟下级的目录）
	catCh := make(chan sip.CatalogFact, 1)
	cancelCat := e.role.OnCatalog(func(f sip.CatalogFact) {
		if f.DeviceID == virtualID {
			select {
			case catCh <- f:
			default:
			}
		}
	})
	defer cancelCat()

	if err := e.role.QueryCatalog(virtualID); err != nil {
		result.Facts = append(result.Facts, "目录查询发送失败: "+err.Error())
	} else {
		select {
		case f := <-catCh:
			result.Passed = registerOK
			result.Facts = append(result.Facts, fmt.Sprintf("级联目录查询返回 %d 条通道", len(f.Items)))
			return result
		case <-e.ctxDone():
			return e.cancelledStage(StageCascade)
		case <-time.After(8 * time.Second):
			result.Issues = append(result.Issues, sip.Issue{
				RuleID:   "CAS-003-CATALOG-TIMEOUT",
				Category: sip.StageCascade,
				Severity: sip.SeverityWarning,
				Title:    "级联目录查询无应答",
				Explain:  "上级平台向级联下级查询目录，8 秒内未收到目录应答。播放端将看不到级联通道。",
				Advice:   []string{"确认下级平台实现 Catalog 查询应答", "检查目录 SN 匹配与分包逻辑"},
			})
			result.Facts = append(result.Facts, "级联目录查询超时（8s）")
		}
	}

	// 注册/心跳通过但目录查询未透传成功 → 环节不通过
	result.Passed = false
	return result
}

// playbackCheck 录像回放全链路校验（REC-002）。
// 检索到录像后：发起 s=Playback 回放 INVITE（时间范围取首条记录、
// 窗口裁剪到 ≤120 秒）→ 绑定真实接收端口收 RTP 5 秒 → 发 BYE 挂断。
// 只回放一小段：完整回放会占用设备解码推流资源数分钟。
func (e *Engine) playbackCheck(result *StageResult, items []sip.RecordItem) {
	// 解析首条记录的时间范围
	const recFmt = "2006-01-02 15:04:05"
	st, err1 := time.ParseInLocation(recFmt, strings.TrimSpace(items[0].StartTime), time.Local)
	et, err2 := time.ParseInLocation(recFmt, strings.TrimSpace(items[0].EndTime), time.Local)
	if err1 != nil || err2 != nil || !et.After(st) {
		result.Facts = append(result.Facts, "回放校验跳过：记录时间格式无法解析")
		return
	}
	if et.Sub(st) > 120*time.Second {
		et = st.Add(120 * time.Second)
	}

	channelID := e.selectChannel()
	ssrc := "1" + fmt.Sprintf("%09d", time.Now().UnixNano()%1000000000) // 回放 SSRC 首位常用 1

	receiver := sip.NewRTPReceiver(0)
	if err := receiver.Start(); err != nil {
		result.Facts = append(result.Facts, "回放校验跳过：接收端口绑定失败")
		return
	}

	fact := "回放 INVITE 未发送"
	resp, err := e.role.SendPlaybackInvite(e.cfg.DeviceID, channelID, receiver.LocalPort(), ssrc, st, et)
	if err != nil {
		result.Facts = append(result.Facts, "回放 INVITE 失败: "+err.Error())
		result.Issues = append(result.Issues, sip.Issue{
			RuleID:   "REC-002-INVITE-FAIL",
			Category: sip.StageRecord,
			Severity: sip.SeverityWarning,
			Title:    "录像回放 INVITE 失败",
			Explain:  fmt.Sprintf("录像检索正常，但发起回放（s=Playback）失败: %s。播放端将无法回看历史录像。", err.Error()),
			Advice:   []string{"确认设备支持回放（部分低成本设备仅支持实时流）", "确认回放时间范围与录像时间重叠", "检查平台回放转发配置"},
		})
	} else if resp.StatusCode != 200 {
		fact = fmt.Sprintf("回放 INVITE 被拒绝（%d %s）", resp.StatusCode, resp.ReasonPhrase)
		result.Facts = append(result.Facts, fact)
		result.Issues = append(result.Issues, sip.Issue{
			RuleID:   "REC-002-INVITE-REJECT",
			Category: sip.StageRecord,
			Severity: sip.SeverityWarning,
			Title:    fmt.Sprintf("录像回放被拒绝（%d）", resp.StatusCode),
			Explain:  fmt.Sprintf("回放 INVITE 返回 %d。常见原因：并发流数限制（486）、时间范围无录像（404/403）、不支持回放（501）。", resp.StatusCode),
			Advice:   []string{"确认设备并发流数上限", "确认回放时间窗口与录像重叠", "确认设备固件支持 GB28181 回放"},
		})
	} else {
		fact = fmt.Sprintf("回放 INVITE 成功（SDP 媒体端口 %d），等待 RTP 5 秒", receiver.LocalPort())
		// 等 RTP 5 秒（可被取消）
		deadline := time.After(5 * time.Second)
	tick:
		for {
			select {
			case <-e.ctxDone():
				break tick
			case <-deadline:
				break tick
			case <-time.After(100 * time.Millisecond):
			}
		}
		stats := receiver.Stats()
		if stats.TotalPackets == 0 {
			result.Facts = append(result.Facts, "回放会话建立但未收到 RTP 流")
			result.Issues = append(result.Issues, sip.Issue{
				RuleID:   "REC-002-NORTP",
				Category: sip.StageRecord,
				Severity: sip.SeverityWarning,
				Title:    "回放会话建立但未收到媒体流",
				Explain:  "回放 INVITE 返回 200，但 5 秒内未收到 RTP。播放端会表现为一直缓冲。可能是设备回放推流异常或 SDP 端口未生效。",
				Advice:   []string{"用 Wireshark 确认是否有流发往本机 SDP 端口", "检查设备回放推流配置与 NAT 环境"},
			})
		} else {
			fact += fmt.Sprintf("，收到 %d 包（%.1f kbps，丢包 %d）", stats.TotalPackets, stats.AvgBitRate, stats.LostPackets)
			if stats.TotalPackets < 25 { // 5 秒 PS 流通常远多于 25 包
				result.Issues = append(result.Issues, sip.Issue{
					RuleID:   "REC-002-LOWRATE",
					Category: sip.StageRecord,
					Severity: sip.SeverityAdvice,
					Title:    "回放码率异常低",
					Explain:  fmt.Sprintf("5 秒内仅收到 %d 个 RTP 包，回放可能缓慢或卡顿。", stats.TotalPackets),
					Advice:   []string{"确认设备回放倍速控制", "检查网络带宽"},
				})
			}
		}
	}
	result.Facts = append(result.Facts, fact)

	receiver.Stop()
	// 结束回放会话（避免占用设备并发流数）
	channelID = e.selectChannel()
	if err := e.role.SendBye(e.cfg.DeviceID, channelID); err == nil {
		result.Facts = append(result.Facts, "已发送 BYE 结束回放会话")
	}
}

// checkVoice 检查语音对讲环节（V1.1）。
// 端口使用操作系统动态分配（bind :0）并实际绑定 UDP socket（PROTO-08：
// 此前随机选端口未监听，设备推流到死端口）；结束后在原 dialog 内发送
// BYE 挂断，避免音频通道被持续占用。
func (e *Engine) checkVoice() *StageResult {
	result := &StageResult{
		Stage:     StageVoice,
		StartTime: time.Now(),
	}
	defer func() {
		result.Duration = time.Since(result.StartTime)
		// 结束语音对讲会话（PROTO-08）：不挂断会占用设备音频通道
		// 注意：selectChannel 内部持锁，不可在外层持锁调用
		channelID := e.selectChannel()
		if err := e.role.SendBye(e.cfg.DeviceID, channelID); err == nil {
			result.Facts = append(result.Facts, "已发送 BYE 结束语音对讲会话")
		}
	}()

	ssrc := "0" + fmt.Sprintf("%09d", time.Now().UnixNano()%1000000000)

	// 语音对讲同样需要真实接收端口：bind :0 由操作系统分配
	voiceReceiver := sip.NewRTPReceiver(0)
	if err := voiceReceiver.Start(); err != nil {
		result.Passed = false
		result.Facts = append(result.Facts, "语音接收端口绑定失败（本机端口被占用或被安全软件拦截）: "+err.Error())
		result.Issues = append(result.Issues, sip.Issue{
			RuleID:   "VOICE-003-NO-PORT",
			Category: sip.StageVoice,
			Severity: sip.SeverityWarning,
			Title:    "本机语音接收端口绑定失败",
			Explain:  "诊断端自身环境问题，与摄像头无关，无法验证语音对讲。",
			Advice:   []string{"检查本机防火墙/安全软件是否拦截 UDP 端口"},
		})
		return result
	}
	mediaPort := voiceReceiver.LocalPort()
	defer voiceReceiver.Stop()

	// selectChannel 内部持锁，不可在外层持锁调用（避免死锁）
	channelID := e.selectChannel()

	resp, err := e.role.SendVoiceInvite(e.cfg.DeviceID, channelID, mediaPort, ssrc)
	if err != nil {
		result.Passed = false
		result.Facts = append(result.Facts, "语音对讲 INVITE 发送失败: "+err.Error())
		return result
	}

	if resp.StatusCode != 200 {
		result.Passed = false
		result.Facts = append(result.Facts, fmt.Sprintf("语音对讲被拒绝: %d", resp.StatusCode))
		result.Issues = append(result.Issues, sip.Issue{
			RuleID:   "VOICE-001-REJECT",
			Category: sip.StageVoice,
			Severity: sip.SeverityWarning,
			Title:    fmt.Sprintf("语音对讲被拒绝（%d）", resp.StatusCode),
			Explain:  "设备拒绝了语音对讲请求。部分设备不支持语音对讲功能。",
			Advice:   []string{"确认设备支持语音对讲", "检查音频通道配置"},
		})
		return result
	}

	// 解析语音对讲 SDP
	fact := sip.VoiceFactFromResponse(resp, channelID)
	if fact.SDP != nil {
		result.Facts = append(result.Facts,
			fmt.Sprintf("语音 SDP: 媒体=%s, 端口=%d, 方向=%s",
				fact.SDP.MediaType, fact.SDP.Port, fact.Direction))
	}

	// SDP 校验：偏差必须转化为明确 Issue 并给出解释（PROTO-08），
	// 不再出现“环节失败却没有任何文字说明”。
	devs := sip.VoiceValidations(fact.SDP)
	if len(devs) == 0 {
		result.Passed = true
		result.Facts = append(result.Facts, "语音对讲协商成功 ✅")
		return result
	}

	result.Passed = false
	result.Issues = append(result.Issues, sip.Issue{
		RuleID:   "VOICE-002-SDP-DEVIATION",
		Category: sip.StageVoice,
		Severity: sip.SeverityWarning,
		Title:    "语音对讲 SDP 协商存在偏差",
		Explain:  "设备返回了 200 OK，但 SDP 存在以下偏差：" + joinDeviations(devs),
		Advice:   []string{"检查设备语音对讲配置与音频编码（PCMA/PCMU）", "确认设备固件支持 a=sendrecv 双向音频"},
	})
	for _, d := range devs {
		result.Facts = append(result.Facts, d.Detail)
	}

	return result
}

// joinDeviations 将 SDP 偏差列表拼接为人话文本。
func joinDeviations(devs []sip.Deviation) string {
	parts := make([]string, 0, len(devs))
	for _, d := range devs {
		parts = append(parts, d.Detail)
	}
	return strings.Join(parts, "；")
}

// checkGB2022 检查 2022 新标合规性（V1.2）。
func (e *Engine) checkGB2022() *StageResult {
	result := &StageResult{
		Stage:     StageGB2022,
		StartTime: time.Now(),
	}
	defer func() {
		result.Duration = time.Since(result.StartTime)
	}()

	// 用注册环节的真实声明算法 + 点播环节的真实 SDP 检测 2022 新标能力。
	session, ok := e.role.Session(e.cfg.DeviceID)
	if !ok {
		result.Passed = false
		result.Facts = append(result.Facts, "设备未注册，无法检测 2022 新标")
		return result
	}

	// session.Algorithm 是设备在鉴权中实际声明并验证通过的算法
	regFact := sip.RegisterFact{
		DeviceID:    e.cfg.DeviceID,
		Algorithm:   session.Algorithm,
		DeclaredAlg: session.Algorithm,
	}

	e.mu.Lock()
	sdp := e.lastInviteSDP
	e.mu.Unlock()
	if sdp == nil {
		result.Facts = append(result.Facts, "点播未成功，SM4/TLS 等 SDP 加密能力未能检测")
	}

	// 执行 2022 新标检测
	gbResult := sip.CheckGB2022(regFact, sdp)

	// 2022 新标为建议/警告级合规性探测，不作为阻断判据
	result.Passed = true
	for _, fact := range gbResult.Facts {
		result.Facts = append(result.Facts, fact)
	}
	result.Issues = append(result.Issues, gbResult.Issues...)

	return result
}

// calculateScore 根据环节结果计算体检得分。
func calculateScore(report *ReportData) int {
	if len(report.Stages) == 0 {
		return 0
	}
	totalStages := 0
	passedStages := 0
	blockingIssues := 0
	warningIssues := 0
	adviceIssues := 0

	for _, s := range report.Stages {
		if s.Skipped {
			continue
		}
		totalStages++
		if s.Passed {
			passedStages++
		}
		for _, iss := range s.Issues {
			switch iss.Severity {
			case sip.SeverityBlocking:
				blockingIssues++
			case sip.SeverityWarning:
				warningIssues++
			case sip.SeverityAdvice:
				adviceIssues++
			}
		}
	}

	if totalStages == 0 {
		return 0
	}

	baseScore := passedStages * 100 / totalStages
	penalty := blockingIssues*15 + warningIssues*5 + adviceIssues*1
	score := baseScore - penalty
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	return score
}

// StageProgress 返回环节进度条（HTML 格式）。
func StageProgress(report *ReportData) string {
	var icons string
	stageOrder := []CheckStage{StageRegister, StageKeepalive, StageCatalog, StageInvite, StageRTP, StageClock, StageDeviceInfo, StagePTZ, StageAlarm, StageRecord, StageVoice, StageGB2022}
	stageLabels := map[CheckStage]string{
		StageRegister:   "注册",
		StageKeepalive:  "保活",
		StageCatalog:    "目录",
		StageInvite:     "点播",
		StageRTP:        "媒体流",
		StageClock:      "时钟",
		StageDeviceInfo: "设备信息",
		StagePTZ:        "云台",
		StageAlarm:      "报警",
		StageRecord:     "录像",
		StageVoice:      "语音",
		StageGB2022:     "2022新标",
	}

	for _, stage := range stageOrder {
		var found *StageResult
		for i := range report.Stages {
			if report.Stages[i].Stage == stage {
				found = &report.Stages[i]
				break
			}
		}
		if found == nil {
			icons += "○"
			continue
		}
		if found.Skipped {
			icons += "○"
		} else if found.Passed {
			icons += "●"
		} else {
			icons += "✗"
		}
		_ = stageLabels
	}
	return icons
}

// SeverityLabel 返回严重程度的中文标签。
func SeverityLabel(s sip.Severity) string {
	switch s {
	case sip.SeverityBlocking:
		return "阻断级"
	case sip.SeverityWarning:
		return "警告级"
	case sip.SeverityAdvice:
		return "建议级"
	}
	return string(s)
}

// ScoreLabel 返回得分的文字标签。
func ScoreLabel(score int) string {
	if score >= 80 {
		return "✅ 通过"
	}
	if score >= 60 {
		return "⚠️ 基本通过"
	}
	return "❌ 不通过"
}

// FormatDuration 格式化持续时间。
func FormatDuration(d time.Duration) string {
	if d < time.Second {
		return strconv.Itoa(int(d.Milliseconds())) + "ms"
	}
	return strconv.Itoa(int(d.Seconds())) + "s"
}
