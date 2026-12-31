//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

var (
	user32          = syscall.NewLazyDLL("user32.dll")
	procMessageBoxW = user32.NewProc("MessageBoxW")
)

// messageBoxW 调用 Win32 MessageBoxW 弹出原生错误消息框。
// 相比 PowerShell 子进程方案：启动快（无 ~1s 进程创建延迟）、
// 无字符串注入风险、无控制台窗口闪现。
func messageBoxW(text string) {
	titlePtr, _ := syscall.UTF16PtrFromString("GBDoctor")
	textPtr, _ := syscall.UTF16PtrFromString(text)
	// MB_OK=0, MB_ICONERROR=0x10, MB_SETFOREGROUND=0x10000, MB_TOPMOST=0x40000
	procMessageBoxW.Call(0, uintptr(unsafe.Pointer(textPtr)), uintptr(unsafe.Pointer(titlePtr)), 0x00010010)
}

// alertBox Windows 实现弹原生消息框
func alertBox(msg string) {
	messageBoxW(msg)
}
