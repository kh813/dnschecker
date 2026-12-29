//go:build windows

package main

import (
	"syscall"
)

const cpUTF8 = 65001

var (
	kernel32               = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleOutputCP = kernel32.NewProc("GetConsoleOutputCP")
	procSetConsoleOutputCP = kernel32.NewProc("SetConsoleOutputCP")
	procGetConsoleCP       = kernel32.NewProc("GetConsoleCP")
	procSetConsoleCP       = kernel32.NewProc("SetConsoleCP")
)

// initConsole switches the Windows console input/output code pages to UTF-8 (65001)
// so Japanese text and Unicode UI symbols render cleanly even in cmd.exe or
// Windows PowerShell 5.1, and returns a cleanup function that restores the original
// code pages on exit.
func initConsole() func() {
	origOutCP, _, _ := procGetConsoleOutputCP.Call()
	origInCP, _, _ := procGetConsoleCP.Call()

	_, _, _ = procSetConsoleOutputCP.Call(uintptr(cpUTF8))
	_, _, _ = procSetConsoleCP.Call(uintptr(cpUTF8))

	return func() {
		if origOutCP != 0 {
			_, _, _ = procSetConsoleOutputCP.Call(origOutCP)
		}
		if origInCP != 0 {
			_, _, _ = procSetConsoleCP.Call(origInCP)
		}
	}
}
