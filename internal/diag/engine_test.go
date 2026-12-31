package diag

import (
	"context"
	"sync"
	"testing"
	"time"

	"gbdoctor/internal/sip"
)

func TestIsVideoChannelCode(t *testing.T) {
	cases := []struct {
		code string
		want bool
	}{
		{"34020000001320000001", true},  // 类型码 131 视频通道
		{"34020000001320000002", true},  // 类型码 132 视频通道
		{"34020000002000000001", false}, // 类型码 200 平台编码
		{"34020000001110000001", false}, // 类型码 111（告警输入等）
		{"short", false},                // 长度不足
		{"", false},
	}
	for _, c := range cases {
		if got := isVideoChannelCode(c.code); got != c.want {
			t.Errorf("isVideoChannelCode(%q) = %v, want %v", c.code, got, c.want)
		}
	}
}

func TestSelectChannelFallback(t *testing.T) {
	e := &Engine{cfg: CheckConfig{DeviceID: "34020000001320000001"}}
	if got := e.selectChannel(); got != "34020000001320000001" {
		t.Errorf("selectChannel 无目录时 = %s, want 设备 ID", got)
	}
}

func TestSelectChannelSnapshot(t *testing.T) {
	e := &Engine{cfg: CheckConfig{DeviceID: "34020000001320000001"}}

	// 目录含一个在线视频通道 + 一个离线视频通道 + 一个报警通道
	online := sip.CatalogItem{DeviceID: "34020000001320000010", Status: "ON"}
	offline := sip.CatalogItem{DeviceID: "34020000001320000011", Status: "OFF"}
	alarm := sip.CatalogItem{DeviceID: "34020000001110000001", Status: "ON"}
	snap := []sip.CatalogItem{alarm, offline, online}
	e.catalogSnap.Store(&snap)

	if got := e.selectChannel(); got != "34020000001320000010" {
		t.Errorf("selectChannel = %s, want 在线视频通道", got)
	}

	// 全部离线 → 回退任意视频通道
	allOff := []sip.CatalogItem{offline, alarm}
	e.catalogSnap.Store(&allOff)
	if got := e.selectChannel(); got != "34020000001320000011" {
		t.Errorf("selectChannel 全离线 = %s, want 视频通道", got)
	}

	// 无视频通道 → 回退设备 ID
	onlyAlarm := []sip.CatalogItem{alarm}
	e.catalogSnap.Store(&onlyAlarm)
	if got := e.selectChannel(); got != "34020000001320000001" {
		t.Errorf("selectChannel 无视频通道 = %s, want 设备 ID", got)
	}
}

// TestSelectChannelConcurrent 验证快照读与写并发安全（-race 下运行）。
// 这是对 DEBT-01 死锁模式的回归保护：selectChannel 无锁，任何位置可安全调用。
func TestSelectChannelConcurrent(t *testing.T) {
	e := &Engine{cfg: CheckConfig{DeviceID: "34020000001320000001"}}

	var wg sync.WaitGroup
	done := make(chan struct{})

	// 写 goroutine：模拟目录应答持续更新快照
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			items := []sip.CatalogItem{{DeviceID: "34020000001320000010", Status: "ON"}}
			e.catalogSnap.Store(&items)
			// 模拟旧实现中的 mu 交互：并发下 mu 保护其它字段，selectChannel 不得依赖 mu
			e.mu.Lock()
			e.clockFact = &sip.ClockFact{}
			e.mu.Unlock()
		}
		close(done)
	}()

	// 多个读 goroutine：高频调用 selectChannel
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				default:
					_ = e.selectChannel()
					// 关键回归点：持锁调用 selectChannel（旧实现会死锁，快照实现安全）
					e.mu.Lock()
					_ = e.selectChannel()
					e.mu.Unlock()
				}
			}
		}()
	}

	wg.Wait()
}

func TestCanceled(t *testing.T) {
	e := &Engine{}
	if e.canceled() {
		t.Error("未设置 ctx 时 canceled() = true, want false")
	}

	ctx, cancel := context.WithCancel(context.Background())
	e.ctx = ctx
	if e.canceled() {
		t.Error("ctx 未取消时 canceled() = true, want false")
	}
	cancel()
	if !e.canceled() {
		t.Error("ctx 取消后 canceled() = false, want true")
	}

	// 取消后 runOrSkip 应返回跳过结果
	r := e.runOrSkip(StageInvite, func() *StageResult {
		t.Error("取消后不应执行环节函数")
		return &StageResult{Stage: StageInvite}
	})
	if !r.Skipped {
		t.Error("取消后 runOrSkip 结果未标记 Skipped")
	}
	if len(r.Facts) == 0 {
		t.Error("取消后 runOrSkip 应携带取消原因")
	}
}

func TestCtxDoneNilSafe(t *testing.T) {
	e := &Engine{}
	// 未设置 ctx 时 ctxDone 返回 nil，select 分支永不触发（这里验证不 panic）
	select {
	case <-e.ctxDone():
		t.Error("nil ctx 不应触发取消信号")
	case <-time.After(10 * time.Millisecond):
	}

	ctx, cancel := context.WithCancel(context.Background())
	e.ctx = ctx
	cancel() // 取消后 ctxDone 应立即触发
	select {
	case <-e.ctxDone():
	case <-time.After(100 * time.Millisecond):
		t.Error("ctx 取消后 ctxDone 应立即触发")
	}
	e.ctx = nil
}

func TestSleepInterrupt(t *testing.T) {
	// 未设置 ctx：退化为普通 Sleep，正常返回
	e := &Engine{}
	start := time.Now()
	e.sleepInterrupt(30 * time.Millisecond)
	if time.Since(start) < 25*time.Millisecond {
		t.Error("sleepInterrupt 未取消时提前返回")
	}

	// ctx 已取消：应立即返回
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e2 := &Engine{ctx: ctx}
	start = time.Now()
	e2.sleepInterrupt(2 * time.Second)
	if time.Since(start) > 500*time.Millisecond {
		t.Error("已取消的 sleepInterrupt 未立即返回")
	}
}
