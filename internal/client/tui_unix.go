//go:build !windows
// +build !windows

package client

import (
	"os"
	"os/signal"
	"syscall"
)

func setupSignals() (<-chan os.Signal, <-chan os.Signal, func()) {
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)

	winchChan := make(chan os.Signal, 1)
	signal.Notify(winchChan, syscall.SIGWINCH)

	stop := func() {
		signal.Stop(sigChan)
		signal.Stop(winchChan)
	}
	return sigChan, winchChan, stop
}
