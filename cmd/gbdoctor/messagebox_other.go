//go:build !windows

package main

import (
	"fmt"
	"os"
)

// alertBox 非 Windows 平台输出到 stderr（无原生消息框）。
// Linux/macOS 通常以 web 模式在服务器上运行，stderr 足够。
func alertBox(msg string) {
	fmt.Fprintf(os.Stderr, "错误: %s\n", msg)
}
