//go:build !windows
// +build !windows

package client

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func isTerminalFile(f *os.File) bool {
	if f == nil {
		return false
	}
	_, err := unix.IoctlGetTermios(int(f.Fd()), ioctlReadTermios)
	return err == nil
}

func getTerminalSize(f *os.File) (int, int, bool) {
	if f == nil {
		return 0, 0, false
	}
	ws, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	if err != nil || ws == nil {
		return 0, 0, false
	}
	return int(ws.Col), int(ws.Row), true
}

func setEcho(f *os.File, enabled bool) (func(), error) {
	if f == nil {
		return func() {}, fmt.Errorf("nil terminal file")
	}
	fd := int(f.Fd())
	termios, err := unix.IoctlGetTermios(fd, ioctlReadTermios)
	if err != nil {
		return func() {}, err
	}
	original := *termios
	if enabled {
		termios.Lflag |= unix.ECHO
	} else {
		termios.Lflag &^= unix.ECHO
	}
	if err := unix.IoctlSetTermios(fd, ioctlWriteTermios, termios); err != nil {
		return func() {}, err
	}
	restore := func() {
		_ = unix.IoctlSetTermios(fd, ioctlWriteTermios, &original)
	}
	return restore, nil
}
