// Package rules 实现 GBDoctor 规则库的加载与管理。
//
// 规则文件为 YAML 格式，与代码解耦（spec §7.3 规则库体系）。
// 内置规则编译进二进制（embed），社区版可在线更新。
package rules

import (
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gbdoctor/internal/sip"
	"gopkg.in/yaml.v3"
)

//go:embed rules.yaml
var builtinRulesYAML []byte

// LoadRules 从 YAML 字节加载规则列表。
func LoadRules(data []byte) ([]sip.Rule, error) {
	// yaml.v3 顶层是列表，直接 unmarshal 为 slice
	var items []sip.Rule
	if err := yaml.Unmarshal(data, &items); err != nil {
		return nil, fmt.Errorf("规则文件解析失败: %w", err)
	}
	return items, nil
}

// LoadBuiltinRules 加载内置规则。
func LoadBuiltinRules() ([]sip.Rule, error) {
	return LoadRules(builtinRulesYAML)
}

// LoadRulesFromFile 从文件加载规则。
func LoadRulesFromFile(path string) ([]sip.Rule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取规则文件失败: %w", err)
	}
	return LoadRules(data)
}

// NewEngineWithBuiltinRules 创建包含内置规则的规则引擎。
// 若存在用户自定义规则目录（UserConfigDir/GBDoctor/rules/*.yaml，
// 或环境变量 GBDOCTOR_RULES_DIR），其内容会追加合并到内置规则之后
// （同 rule_id 时后者覆盖前者），实现规则库热更新/自定义扩展。
func NewEngineWithBuiltinRules() (*sip.RuleEngine, error) {
	builtin, err := LoadBuiltinRules()
	if err != nil {
		return nil, err
	}
	userRules, userErr := LoadUserRules()
	if userErr != nil {
		// 自定义规则加载失败不阻塞启动，仅记录到 stderr 便于排查
		fmt.Fprintf(os.Stderr, "[GBDoctor] 用户自定义规则加载失败（已忽略）: %v\n", userErr)
	}

	// 同 rule_id 去重：后加载的用户规则覆盖内置规则
	byID := make(map[string]sip.Rule, len(builtin)+len(userRules))
	order := make([]string, 0, len(builtin)+len(userRules))
	for _, r := range builtin {
		if _, exists := byID[r.ID]; !exists {
			order = append(order, r.ID)
		}
		byID[r.ID] = r
	}
	for _, r := range userRules {
		if _, exists := byID[r.ID]; !exists {
			order = append(order, r.ID)
		}
		byID[r.ID] = r
	}

	engine := sip.NewRuleEngine()
	for _, id := range order {
		engine.AddRule(byID[id])
	}
	return engine, nil
}

// userRulesDir 返回用户自定义规则目录（GBDOCTOR_RULES_DIR 优先）。
func userRulesDir() string {
	if dir := os.Getenv("GBDOCTOR_RULES_DIR"); dir != "" {
		return dir
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		return filepath.Join(cfgDir, "GBDoctor", "rules")
	}
	return ""
}

// LoadUserRules 加载用户自定义规则目录下的全部 *.yaml/*.yml 文件。
// 目录不存在视为无自定义规则（返回空列表而非错误）。
func LoadUserRules() ([]sip.Rule, error) {
	dir := userRulesDir()
	if dir == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var all []sip.Rule
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
			continue
		}
		rules, err := LoadRulesFromFile(filepath.Join(dir, name))
		if err != nil {
			// 单个文件损坏不阻塞其它文件，继续加载
			fmt.Fprintf(os.Stderr, "[GBDoctor] 自定义规则文件 %s 加载失败（已跳过）: %v\n", name, err)
			continue
		}
		all = append(all, rules...)
	}
	return all, nil
}
