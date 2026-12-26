//go:build linux || darwin

package client

import (
	"strings"
	"syscall"
	"testing"
)

func assertEnteredAlternateScreen(t *testing.T, out string) {
	t.Helper()
	enter := strings.Index(out, ansiEnterAltScreen)
	hide := strings.Index(out, ansiCursorHide)
	if enter < 0 || hide < 0 || hide < enter {
		t.Fatalf("missing alternate screen enter/cursor hide ordering: %q", out)
	}
}

func assertRestoredTerminal(t *testing.T, out, expectedMessage string) {
	t.Helper()
	restore := strings.Index(out, ansiRestore)
	if restore < 0 {
		t.Fatalf("missing terminal restore sequence: %q", out)
	}
	enter := strings.Index(out, ansiEnterAltScreen)
	if enter < 0 || restore < enter {
		t.Fatalf("restore sequence not after alternate screen enter: %q", out)
	}
	if got := strings.Count(out, ansiRestore); got != 1 {
		t.Fatalf("restore sequence written %d times, want 1: %q", got, out)
	}
	msg := strings.Index(out, expectedMessage)
	if msg < 0 || msg < restore {
		t.Fatalf("cleanup message %q missing or before restore: %q", expectedMessage, out)
	}
}

func TestPTYSignalsRestoreTerminal(t *testing.T) {
	cases := []struct {
		name string
		sig  syscall.Signal
	}{
		{"SIGINT", syscall.SIGINT},
		{"SIGTERM", syscall.SIGTERM},
		{"SIGHUP", syscall.SIGHUP},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := startPTYSession(t, "", 30, 100)
			out := s.cap.waitFor(t, "example.com/magic", ptyWaitTimeout)
			assertEnteredAlternateScreen(t, out)
			s.signal(tc.sig)
			if err := s.waitExit(ptyWaitTimeout); err != nil {
				t.Fatalf("PTY helper exited with error after %s: %v", tc.name, err)
			}
			out = s.cap.waitFor(t, "Disconnected", ptyWaitTimeout)
			assertRestoredTerminal(t, out, "Disconnected")
		})
	}
}

func TestPTYPanicRecoveryRestoresTerminal(t *testing.T) {
	s := startPTYSession(t, ptyScenarioPanic, 30, 100)
	out := s.cap.waitFor(t, "example.com/magic", ptyWaitTimeout)
	assertEnteredAlternateScreen(t, out)
	s.writeInput("x\n")
	if err := s.waitExit(ptyWaitTimeout); err != nil {
		t.Fatalf("PTY helper exited with error after panic recovery: %v", err)
	}
	out = s.cap.waitFor(t, "Unexpected error: synthetic terminal panic", ptyWaitTimeout)
	assertRestoredTerminal(t, out, "Unexpected error: synthetic terminal panic")
}

func TestPTYResizeRestoresTerminal(t *testing.T) {
	s := startPTYSession(t, "", 30, 100)
	out := s.cap.waitFor(t, "example.com/magic", ptyWaitTimeout)
	assertEnteredAlternateScreen(t, out)
	before := strings.Count(out, ansiFullRedraw)
	if before < 1 {
		t.Fatalf("initial frame did not render: %q", out)
	}
	s.resize(45, 140)
	s.signal(syscall.SIGWINCH)
	out = s.cap.waitForCount(t, ansiFullRedraw, before+1, ptyWaitTimeout)
	if strings.Contains(out, "\033[?1049l") {
		t.Fatalf("terminal restored before shutdown: %q", out)
	}
	s.signal(syscall.SIGTERM)
	if err := s.waitExit(ptyWaitTimeout); err != nil {
		t.Fatalf("PTY helper exited with error after resize: %v", err)
	}
	out = s.cap.waitFor(t, "Disconnected", ptyWaitTimeout)
	assertRestoredTerminal(t, out, "Disconnected")
}
