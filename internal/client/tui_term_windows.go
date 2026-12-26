//go:build windows

package client

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

func isTerminalFile(f *os.File) bool {
	if f == nil {
		return false
	}
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(f.Fd()), &mode) == nil
}

func getTerminalSize(f *os.File) (int, int, bool) {
	if f == nil {
		return 0, 0, false
	}
	var info windows.ConsoleScreenBufferInfo
	if err := windows.GetConsoleScreenBufferInfo(windows.Handle(f.Fd()), &info); err != nil {
		return 0, 0, false
	}
	w := int(info.Window.Right-info.Window.Left) + 1
	h := int(info.Window.Bottom-info.Window.Top) + 1
	if w <= 0 || h <= 0 {
		return 0, 0, false
	}
	return w, h, true
}

func setEcho(f *os.File, enabled bool) (func(), error) {
	if f == nil {
		return func() {}, fmt.Errorf("nil terminal file")
	}
	handle := windows.Handle(f.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(handle, &mode); err != nil {
		return func() {}, err
	}
	original := mode
	if enabled {
		mode |= windows.ENABLE_ECHO_INPUT
	} else {
		mode &^= windows.ENABLE_ECHO_INPUT
	}
	if err := windows.SetConsoleMode(handle, mode); err != nil {
		return func() {}, err
	}
	restore := func() {
		_ = windows.SetConsoleMode(handle, original)
	}
	return restore, nil
}
