package client

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"ssrok/internal/constants"
	"ssrok/internal/tunnel"
)

const (
	ColorReset  = constants.ColorReset
	ColorBold   = constants.ColorBold
	ColorDim    = constants.ColorDim
	ColorCyan   = constants.ColorCyan
	ColorGreen  = constants.ColorGreen
	ColorYellow = constants.ColorYellow
	ColorRed    = constants.ColorRed
	ColorPurple = constants.ColorPurple
)

const (
	maxTUIErrorMessage = 300
	maxTUIHintWidth    = 240
)

const (
	tuiRefreshInterval = time.Second
	resizeDebounce     = 150 * time.Millisecond
)

type TUIOptions struct {
	Tunnel              *tunnel.Tunnel
	PublicURL           string
	MagicURL            string
	DashboardDisplayURL string
	DashboardPollURL    string
	DashboardToken      string
	DashboardAvailable  bool
	ExpiresAt           time.Time
	DurationDisplay     string
	Errors              <-chan error
}

func PrintBanner() {
	color := colorEnabled()
	version := sanitizeLine(constants.Version, 32)
	fmt.Println()
	fmt.Printf("  %s %s\n",
		style(color, constants.ColorBold+constants.ColorCyan, "ssrok"),
		style(color, constants.ColorBold, "v"+version))
	fmt.Printf("  %s\n", style(color, constants.ColorDim, "Secure Ephemeral Reverse Proxy"))
	fmt.Printf("  %s\n", style(color, constants.ColorYellow, "⚠️  This is a proxy - cannot verify request source. Handle with caution."))
	fmt.Println()
}

func PrintHint(text string) {
	width := terminalWidth() - 2
	if width > maxTUIHintWidth {
		width = maxTUIHintWidth
	}
	if width < 1 {
		width = 1
	}
	text = sanitizeLine(text, width)
	fmt.Printf("  %s\n", style(colorEnabled(), constants.ColorDim, text))
}

func PrintStep(number int, text string) {
	color := colorEnabled()
	text = sanitizeLine(text, terminalWidth()-8)
	fmt.Printf("  %s %s\n", style(color, constants.ColorBold+constants.ColorCyan, "▸"), text)
}

func PrintField(label, value, valueColor string) {
	fmt.Println(formatField(label, value, valueColor, terminalWidth(), colorEnabled()))
}

func PrintSep() {
	width := terminalWidth() - 2
	if width < 1 {
		width = 1
	}
	fmt.Printf("  %s\n", style(colorEnabled(), constants.ColorDim, strings.Repeat("─", width)))
}

func PrintError(text string) {
	width := terminalWidth() - 4
	if width < 1 {
		width = 1
	}
	text = sanitizeLine(text, width)
	fmt.Printf("  %s\n", style(colorEnabled(), constants.ColorRed, text))
}

func StartTUI(opts TUIOptions) {
	useANSI, useColor := terminalCapabilities()
	width, height := terminalSize()
	state := newTUIState(opts, useANSI, useColor, width, height)
	renderer := newTUIRenderer(os.Stdout, state)

	var (
		exitMessage string
		recovered   any
		stopSignals func()
		ticker      *time.Ticker
		resizeTimer *time.Timer
		statsWG     sync.WaitGroup
	)

	defer func() {
		if r := recover(); r != nil {
			recovered = r
		}
		if resizeTimer != nil {
			resizeTimer.Stop()
		}
		if ticker != nil {
			ticker.Stop()
		}
		statsWG.Wait()
		if stopSignals != nil {
			stopSignals()
		}
		if opts.Tunnel != nil {
			_ = opts.Tunnel.Close()
		}
		renderer.Restore()
		switch {
		case recovered != nil:
			writePlainLine(os.Stderr, "Unexpected error: "+sanitizeLine(fmt.Sprint(recovered), maxTUIErrorMessage), maxTUIErrorMessage)
		case exitMessage != "":
			writePlainLine(os.Stdout, exitMessage, maxTUIErrorMessage)
		}
	}()

	renderer.Enter()

	var sigChan, winchChan <-chan os.Signal
	sigChan, winchChan, stopSignals = setupSignals()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dashStatsChan := make(chan int64, 1)
	if opts.DashboardAvailable && opts.DashboardPollURL != "" {
		client := &http.Client{Timeout: dashboardStatsTimeout}
		statsWG.Add(1)
		go func() {
			defer statsWG.Done()
			runStatsPoller(ctx, client, opts.DashboardPollURL, opts.DashboardToken, dashboardStatsInterval, dashStatsChan)
		}()
	}

	ticker = time.NewTicker(tuiRefreshInterval)
	var resizeC <-chan time.Time
	cache := newDashboardStatsCache(dashboardStatsTTL)

	now := time.Now()
	renderer.Render(now, cache.active(now), true)

	for {
		select {
		case <-sigChan:
			exitMessage = "Disconnected"
			return
		case err, ok := <-opts.Errors:
			if !ok || err == nil {
				exitMessage = "Server closed the connection"
			} else {
				exitMessage = formatTunnelError(err)
			}
			return
		case value := <-dashStatsChan:
			now = time.Now()
			cache.update(value, now)
			renderer.Render(now, cache.active(now), false)
		case <-winchChan:
			if resizeTimer == nil {
				resizeTimer = time.NewTimer(resizeDebounce)
			} else {
				if !resizeTimer.Stop() {
					select {
					case <-resizeTimer.C:
					default:
					}
				}
				resizeTimer.Reset(resizeDebounce)
			}
			resizeC = resizeTimer.C
		case <-resizeC:
			resizeC = nil
			now = time.Now()
			w, h := terminalSize()
			state.resize(w, h)
			renderer.Render(now, cache.active(now), true)
		case <-ticker.C:
			now = time.Now()
			if w, h, ok := getTerminalSize(os.Stdout); ok && (w != state.width || h != state.height) {
				state.resize(w, h)
				renderer.Render(now, cache.active(now), true)
				continue
			}
			if !opts.ExpiresAt.IsZero() && !now.Before(opts.ExpiresAt) {
				renderer.Render(now, cache.active(now), false)
				exitMessage = "Session expired"
				return
			}
			renderer.Render(now, cache.active(now), false)
		}
	}
}

func formatTunnelError(err error) string {
	if err == nil {
		return "Server closed the connection"
	}
	msg := sanitizeLine(err.Error(), maxTUIErrorMessage)
	if strings.Contains(strings.ToLower(msg), "server closed") {
		return "Server closed the connection"
	}
	return "Error: " + msg
}
