//go:build linux || darwin

package client

import (
	"bytes"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	ptyHelperEnv     = "SSROK_TUI_PTY_HELPER"
	ptyScenarioEnv   = "SSROK_TUI_PTY_SCENARIO"
	ptyScenarioPanic = "panic"
	ptyWaitTimeout   = 5 * time.Second
	ptyReadChunkSize = 4096
)

const (
	ansiEnterAltScreen = "\033[?1049h"
	ansiCursorHide     = "\033[?25l"
	ansiFullRedraw     = "\033[0m\033[2J\033[H"
	ansiRestore        = "\033[0m\033[2J\033[H\033[?25h\033[?1049l"
)

type ptyPanicError struct{}

func (ptyPanicError) Error() string {
	panic("synthetic terminal panic")
}

func TestPTYHelperProcess(t *testing.T) {
	if os.Getenv(ptyHelperEnv) != "1" {
		return
	}
	errCh := make(chan error, 1)
	if os.Getenv(ptyScenarioEnv) == ptyScenarioPanic {
		go func() {
			var buf [1]byte
			_, _ = os.Stdin.Read(buf[:])
			errCh <- ptyPanicError{}
		}()
	}
	StartTUI(TUIOptions{
		PublicURL:       "https://example.com/public",
		MagicURL:        "https://example.com/magic?token=abc",
		DurationDisplay: "1 hour",
		Errors:          errCh,
	})
}

type ptyCapture struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	notify chan struct{}
	done   chan struct{}
}

func startPTYCapture(master *os.File) *ptyCapture {
	c := &ptyCapture{notify: make(chan struct{}, 1), done: make(chan struct{})}
	go func() {
		defer close(c.done)
		chunk := make([]byte, ptyReadChunkSize)
		for {
			n, err := master.Read(chunk)
			if n > 0 {
				c.mu.Lock()
				c.buf.Write(chunk[:n])
				c.mu.Unlock()
				select {
				case c.notify <- struct{}{}:
				default:
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return c
}

func (c *ptyCapture) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

func (c *ptyCapture) waitFor(t *testing.T, substr string, timeout time.Duration) string {
	t.Helper()
	return c.waitForMatch(t, timeout, func(out string) bool {
		return strings.Contains(out, substr)
	}, "substring "+substr)
}

func (c *ptyCapture) waitForCount(t *testing.T, substr string, count int, timeout time.Duration) string {
	t.Helper()
	return c.waitForMatch(t, timeout, func(out string) bool {
		return strings.Count(out, substr) >= count
	}, substr+" count "+strconv.Itoa(count))
}

func (c *ptyCapture) waitForMatch(t *testing.T, timeout time.Duration, match func(string) bool, desc string) string {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		out := c.String()
		if match(out) {
			return out
		}
		select {
		case <-c.notify:
		case <-timer.C:
			t.Fatalf("timed out waiting for %s in PTY output: %q", desc, out)
		}
	}
}

type ptySession struct {
	t      *testing.T
	master *os.File
	cmd    *exec.Cmd
	cap    *ptyCapture
	waitCh chan error
	waited bool
}

func startPTYSession(t *testing.T, scenario string, rows, cols uint16) *ptySession {
	t.Helper()
	master, slave, err := openPTY()
	if err != nil {
		t.Fatalf("open PTY: %v", err)
	}
	if err := setPTYSize(master, rows, cols); err != nil {
		_ = master.Close()
		_ = slave.Close()
		t.Fatalf("set PTY size: %v", err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestPTYHelperProcess$", "-test.timeout=30s")
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	cmd.Env = ptyHelperEnvList(scenario)
	if err := cmd.Start(); err != nil {
		_ = master.Close()
		_ = slave.Close()
		t.Fatalf("start PTY helper: %v", err)
	}
	_ = slave.Close()

	s := &ptySession{
		t:      t,
		master: master,
		cmd:    cmd,
		cap:    startPTYCapture(master),
		waitCh: make(chan error, 1),
	}
	go func() {
		s.waitCh <- cmd.Wait()
	}()
	t.Cleanup(s.cleanup)
	return s
}

func ptyHelperEnvList(scenario string) []string {
	env := make([]string, 0, len(os.Environ())+3)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, ptyHelperEnv+"=") ||
			strings.HasPrefix(kv, ptyScenarioEnv+"=") ||
			strings.HasPrefix(kv, "TERM=") ||
			strings.HasPrefix(kv, "NO_COLOR=") {
			continue
		}
		env = append(env, kv)
	}
	return append(env,
		ptyHelperEnv+"=1",
		ptyScenarioEnv+"="+scenario,
		"TERM=xterm-256color",
	)
}

func setPTYSize(f *os.File, rows, cols uint16) error {
	return unix.IoctlSetWinsize(int(f.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: rows, Col: cols})
}

func (s *ptySession) signal(sig os.Signal) {
	s.t.Helper()
	if err := s.cmd.Process.Signal(sig); err != nil {
		s.t.Fatalf("signal %v: %v", sig, err)
	}
}

func (s *ptySession) writeInput(data string) {
	s.t.Helper()
	if _, err := s.master.Write([]byte(data)); err != nil {
		s.t.Fatalf("write PTY input: %v", err)
	}
}

func (s *ptySession) resize(rows, cols uint16) {
	s.t.Helper()
	if err := setPTYSize(s.master, rows, cols); err != nil {
		s.t.Fatalf("resize PTY: %v", err)
	}
}

func (s *ptySession) waitExit(timeout time.Duration) error {
	s.t.Helper()
	select {
	case err := <-s.waitCh:
		s.waited = true
		return err
	case <-time.After(timeout):
		_ = s.cmd.Process.Kill()
		<-s.waitCh
		s.waited = true
		s.t.Fatalf("PTY helper did not exit within %s; output: %q", timeout, s.cap.String())
		return nil
	}
}

func (s *ptySession) cleanup() {
	if !s.waited {
		_ = s.cmd.Process.Kill()
		select {
		case <-s.waitCh:
		case <-time.After(ptyWaitTimeout):
		}
		s.waited = true
	}
	select {
	case <-s.cap.done:
	case <-time.After(time.Second):
	}
	_ = s.master.Close()
}
