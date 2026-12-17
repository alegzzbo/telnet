//go:build windows

package main

import (
	"os"
	"sync"
	"syscall"
	"unsafe"
)

const (
	enableProcessedOutput           = 0x0001
	enableVirtualTerminalProcessing = 0x0004
	enableVirtualTerminalInput      = 0x0200
)

var (
	kernel32           = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode = kernel32.NewProc("GetConsoleMode")
	procSetConsoleMode = kernel32.NewProc("SetConsoleMode")

	consoleVTMu        sync.Mutex
	hasSavedStdoutMode bool
	savedStdoutMode    uint32
)

func getConsoleMode(handle uintptr) (uint32, bool) {
	var mode uint32
	r, _, _ := procGetConsoleMode.Call(handle, uintptr(unsafe.Pointer(&mode)))
	return mode, r != 0
}

func setConsoleMode(handle uintptr, mode uint32) bool {
	r, _, _ := procSetConsoleMode.Call(handle, uintptr(mode))
	return r != 0
}

// enableConsoleVT enables virtual terminal input/output on Windows consoles so
// arrow/navigation keys arrive as VT sequences and ANSI escapes render properly.
func enableConsoleVT() {
	if inMode, ok := getConsoleMode(os.Stdin.Fd()); ok {
		setConsoleMode(os.Stdin.Fd(), inMode|enableVirtualTerminalInput)
	}

	if outMode, ok := getConsoleMode(os.Stdout.Fd()); ok {
		consoleVTMu.Lock()
		if !hasSavedStdoutMode {
			savedStdoutMode = outMode
			hasSavedStdoutMode = true
		}
		consoleVTMu.Unlock()
		setConsoleMode(os.Stdout.Fd(), outMode|enableProcessedOutput|enableVirtualTerminalProcessing)
	}
}

// disableConsoleVT restores the original Windows console stdout mode.
func disableConsoleVT() {
	consoleVTMu.Lock()
	restore := hasSavedStdoutMode
	mode := savedStdoutMode
	hasSavedStdoutMode = false
	consoleVTMu.Unlock()

	if restore {
		setConsoleMode(os.Stdout.Fd(), mode)
	}
}
