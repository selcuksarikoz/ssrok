//go:build windows
// +build windows

package client

import (
	"os"
	"os/signal"
	"syscall"
)

func setupSignals() (<-chan os.Signal, <-chan os.Signal, func()) {
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	stop := func() {
		signal.Stop(sigChan)
	}
	return sigChan, nil, stop
}
