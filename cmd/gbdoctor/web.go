package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"gbdoctor/internal/web"
)

// cmdWeb 启动 Web UI 服务器。
// gbdoctor web [flags]
// -port   HTTP 端口（默认 8080；可用环境变量 GBDOCTOR_WEB_PORT 覆盖）
// -host   监听地址（默认 127.0.0.1；服务器/Docker 部署请传 0.0.0.0，
//
//	可用环境变量 GBDOCTOR_WEB_HOST 覆盖；对外暴露时建议配合
//	GBDOCTOR_WEB_TOKEN 开启访问令牌）
//
// -open   是否自动打开浏览器（默认 true，仅本机监听时生效）
func cmdWeb(args []string) {
	// 环境变量优先级低于命令行参数
	host := os.Getenv("GBDOCTOR_WEB_HOST")
	if host == "" {
		host = "127.0.0.1"
	}
	port := 8080
	if p := os.Getenv("GBDOCTOR_WEB_PORT"); p != "" {
		if v, err := strconv.Atoi(p); err == nil && v > 0 && v < 65536 {
			port = v
		}
	}
	openBrowser := true
	tlsCert := ""
	tlsKey := ""

	// 简单 flag 解析
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "-port" || args[i] == "--port":
			if i+1 < len(args) {
				if p, err := strconv.Atoi(args[i+1]); err == nil {
					port = p
				}
				i++
			}
		case args[i] == "-host" || args[i] == "--host":
			if i+1 < len(args) {
				host = args[i+1]
				i++
			}
		case args[i] == "-tls-cert" || args[i] == "--tls-cert":
			if i+1 < len(args) {
				tlsCert = args[i+1]
				i++
			}
		case args[i] == "-tls-key" || args[i] == "--tls-key":
			if i+1 < len(args) {
				tlsKey = args[i+1]
				i++
			}
		case args[i] == "-no-open" || args[i] == "--no-open":
			openBrowser = false
		case args[i] == "-help" || args[i] == "--help" || args[i] == "-h":
			fmt.Println(`gbdoctor web [flags]

启动 Web UI 服务器（含诊断 API + 实时 WebSocket 推送）。

Flags:
  -host string      监听地址（默认 127.0.0.1；服务器/Docker 部署请传 0.0.0.0）
  -port int         HTTP 端口（默认 8080）
  -tls-cert string  TLS 证书文件（配合 -tls-key 启用 HTTPS）
  -tls-key string   TLS 私钥文件
  -no-open          不自动打开浏览器

Environment:
  GBDOCTOR_WEB_HOST    监听地址（-host 未指定时生效）
  GBDOCTOR_WEB_PORT    HTTP 端口（-port 未指定时生效）
  GBDOCTOR_WEB_TOKEN   访问令牌（设置后所有 API/WS 请求需携带 X-GBDoctor-Token）
  GBDOCTOR_REPORT_DIR  体检报告持久化目录
  GBDOCTOR_RULES_DIR   用户自定义规则目录（*.yaml，追加合并到内置规则）`)
			return
		}
	}

	// 仅监听本机回环时才自动打开浏览器
	listeningLocal := host == "127.0.0.1" || host == "localhost" || host == "::1"
	if !listeningLocal {
		openBrowser = false
		if os.Getenv("GBDOCTOR_WEB_TOKEN") == "" {
			logf("警告: 正在监听 %s，所有局域网/可达网络均可访问本工具。建议设置环境变量 GBDOCTOR_WEB_TOKEN 开启访问令牌。", host)
		}
	}

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	// 检查端口是否被占用
	if ln, err := net.Listen("tcp", addr); err != nil {
		// 端口被占用，尝试下一个
		logf("端口 %d 被占用，尝试下一个端口...", port)
		found := false
		for p := port + 1; p <= port+10; p++ {
			addr = net.JoinHostPort(host, strconv.Itoa(p))
			if ln2, err2 := net.Listen("tcp", addr); err2 == nil {
				ln2.Close()
				port = p
				addr = net.JoinHostPort(host, strconv.Itoa(port))
				found = true
				break
			}
		}
		if !found {
			msg := fmt.Sprintf("无法绑定端口 %d-%d，可能被其他程序占用。\n请关闭占用端口的程序后重试，\n或使用命令行指定端口: gbdoctor web -port 9000", port, port+10)
			logf("错误: %s", msg)
			alertBox(msg)
			os.Exit(1)
		}
	} else {
		ln.Close()
	}

	server := web.NewServer(version)
	scheme := "http"
	if tlsCert != "" && tlsKey != "" {
		scheme = "https"
	}
	url := fmt.Sprintf("%s://%s:%d", scheme, hostForDisplay(host), port)

	logf("GBDoctor Web UI %s", version)
	logf("地址: %s", url)
	logf("按 Ctrl+C 退出")
	logf("%s", strings.Repeat("-", 46))

	if openBrowser {
		go func() {
			time.Sleep(300 * time.Millisecond) // 等服务器就绪
			openURL(fmt.Sprintf("http://127.0.0.1:%d", port))
		}()
	}

	var err error
	if scheme == "https" {
		err = server.StartTLS(addr, tlsCert, tlsKey)
	} else {
		err = server.Start(addr)
	}
	if err != nil {
		msg := fmt.Sprintf("Web 服务器启动失败: %v", err)
		logf("错误: %s", msg)
		alertBox(msg)
		os.Exit(1)
	}
}

// hostForDisplay 0.0.0.0 等监听地址在提示中显示为可访问的形式。
func hostForDisplay(host string) string {
	if host == "0.0.0.0" || host == "" || host == "::" {
		return "127.0.0.1（本机）或本机局域网 IP"
	}
	return host
}

// openURL 跨平台打开浏览器。
func openURL(url string) {
	var cmd string
	var args []string

	switch runtime.GOOS {
	case "windows":
		cmd = "rundll32"
		args = []string{"url.dll,FileProtocolHandler", url}
	case "darwin":
		cmd = "open"
		args = []string{url}
	default: // linux 等
		cmd = "xdg-open"
		args = []string{url}
	}

	exec.Command(cmd, args...).Start()
}

// 日志文件互斥锁 + 大小上限（logf 可能被并发调用）。
var (
	logMu       sync.Mutex
	logMaxBytes = int64(5 << 20) // 5MB，超过后轮转为 .old
)

// logf 输出日志到 stderr（CLI 模式）和日志文件（GUI 模式）。
// 日志优先写入用户数据目录（Program Files 等受保护目录下无写权限
// 时静默失败的问题由此规避），并按大小轮转。
func logf(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	fmt.Fprintln(os.Stderr, msg)

	// 在 Windows GUI 模式下（无控制台），同时写到日志文件
	if runtime.GOOS == "windows" {
		logMu.Lock()
		defer logMu.Unlock()
		logPath := logFilePath()
		if logPath == "" {
			return
		}
		// 大小轮转：超过 5MB 时将当前日志重命名为 .old，重新开始记录
		if st, err := os.Stat(logPath); err == nil && st.Size() > logMaxBytes {
			_ = os.Remove(logPath + ".old")
			_ = os.Rename(logPath, logPath+".old")
		}
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err == nil {
			fmt.Fprintf(f, "[%s] %s\n", time.Now().Format("2006-01-02 15:04:05"), msg)
			f.Close()
		}
	}
}

// logFilePath 返回日志文件路径：优先用户数据目录，回退 exe 同目录。
func logFilePath() string {
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		dir := filepath.Join(cfgDir, "GBDoctor", "logs")
		if os.MkdirAll(dir, 0755) == nil {
			return filepath.Join(dir, "gbdoctor.log")
		}
	}
	exePath, err := os.Executable()
	if err != nil {
		return ""
	}
	return filepath.Join(filepath.Dir(exePath), "gbdoctor.log")
}
