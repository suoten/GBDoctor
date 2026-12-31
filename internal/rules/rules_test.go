package rules

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadUserRulesMissingDir(t *testing.T) {
	t.Setenv("GBDOCTOR_RULES_DIR", filepath.Join(t.TempDir(), "not-exist"))
	rules, err := LoadUserRules()
	if err != nil {
		t.Fatalf("LoadUserRules 不存在目录应返回空而非错误: %v", err)
	}
	if len(rules) != 0 {
		t.Errorf("LoadUserRules = %d 条, want 0", len(rules))
	}
}

func TestLoadUserRulesMerge(t *testing.T) {
	dir := t.TempDir()
	// 自定义规则：覆盖内置 + 新增
	custom := `- rule_id: RTP-001-HIGH-LOSS
  category: rtp
  severity: advice
  trigger:
    condition: "loss"
  title: "自定义: 丢包率阈值调整"
  evidence:
    - "测试"
  explain: "用户自定义覆盖内置规则"
  advice:
    - "无"
- rule_id: USER-001-CUSTOM
  category: rtp
  severity: warning
  trigger:
    condition: "loss"
  title: "用户自定义规则"
  evidence:
    - "测试"
  explain: "新增规则"
  advice:
    - "无"
`
	if err := os.WriteFile(filepath.Join(dir, "custom.yaml"), []byte(custom), 0644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GBDOCTOR_RULES_DIR", dir)

	rules, err := LoadUserRules()
	if err != nil {
		t.Fatalf("LoadUserRules: %v", err)
	}
	if len(rules) != 2 {
		t.Fatalf("LoadUserRules = %d 条, want 2", len(rules))
	}

	// NewEngineWithBuiltinRules 合并：USER-001 新增，RTP-001 被覆盖为 advice
	engine, err := NewEngineWithBuiltinRules()
	if err != nil {
		t.Fatalf("NewEngineWithBuiltinRules: %v", err)
	}
	if engine.RuleCount() < 56 {
		t.Errorf("合并后规则数 = %d, 应 >= 56（内置 53+VID 3，加用户 1 条新增）", engine.RuleCount())
	}
}

func TestLoadUserRulesBadFileSkipped(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte("{{{{不是yaml"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("忽略非 yaml"), 0644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GBDOCTOR_RULES_DIR", dir)
	rules, err := LoadUserRules()
	if err != nil {
		t.Fatalf("坏文件不应导致整体失败: %v", err)
	}
	if len(rules) != 0 {
		t.Errorf("坏 yaml 与 txt 均应被跳过, got %d 条", len(rules))
	}
}
