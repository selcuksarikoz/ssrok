package client

import (
	"fmt"
	"net"
	"strconv"
	"time"

	"ssrok/internal/constants"
	"ssrok/internal/dashboard"
	"ssrok/internal/tunnel"
	"ssrok/internal/utils"
)

// Start initializes the client, runs the wizard, and manages the tunnel lifecycle.
func Start(targetHost string, targetPort int, useTLS bool, isScreen bool) {
	serverURL := utils.GetEnv("SSROK_SERVER", constants.DefaultServerURL)
	serverURL, skipTLSVerify := utils.NormalizeServerURL(serverURL)

	PrintBanner()

	warning, err := validateServerURL(serverURL)
	if err != nil {
		PrintError(err.Error())
		return
	}
	if warning != "" {
		PrintHint(warning)
	}
	if skipTLSVerify {
		PrintHint("Warning: TLS certificate verification is disabled")
	}

	config := RunConfigWizard(targetHost, targetPort, useTLS, isScreen)
	config.Screen = isScreen

	PrintSep()
	PrintHint("🔒 E2EE Active (ChaCha20-Poly1305)")
	PrintHint("Connecting...")

	resp, err := utils.RegisterTunnel(serverURL, config, skipTLSVerify)
	if err != nil && shouldFallbackToHTTPS(serverURL, err) {
		if httpsURL, upgradeErr := upgradeHTTPToHTTPS(serverURL); upgradeErr == nil {
			PrintHint("HTTP connection failed, attempting HTTPS...")
			serverURL = httpsURL
			_, skipTLSVerify = utils.NormalizeServerURL(serverURL)
			if skipTLSVerify {
				PrintHint("Warning: TLS certificate verification is disabled")
			}
			if warning, validateErr := validateServerURL(serverURL); validateErr == nil && warning != "" {
				PrintHint(warning)
			}
			resp, err = utils.RegisterTunnel(serverURL, config, skipTLSVerify)
		}
	}
	if err != nil {
		PrintError("Failed to connect: " + err.Error())
		return
	}

	wsURL := utils.ConstructWSURL(resp.URL, resp.Token, resp.UUID)
	tunnelUUID := resp.UUID
	if tunnelUUID == "" {
		tunnelUUID = utils.ExtractUUID(resp.URL)
	}
	targetAddr := net.JoinHostPort(targetHost, strconv.Itoa(targetPort))
	t, err := tunnel.ConnectClient(wsURL, targetAddr, tunnelUUID, skipTLSVerify, useTLS, config.E2EE)
	if err != nil {
		PrintError(err.Error())
		return
	}
	defer t.Close()

	expiresAt := time.Now().Add(resp.ExpiresIn)
	durationDisplay := utils.FormatDuration(resp.ExpiresIn)

	magicURL, err := buildMagicURL(resp.URL, resp.Token)
	if err != nil {
		PrintError("Invalid server URL: " + err.Error())
		return
	}
	displayPublicURL := sanitizeLine(stripPort8080(resp.URL), 0)
	displayMagicURL := sanitizeLine(stripPort8080(magicURL), 0)

	baseDashboardURL := fmt.Sprintf("http://%s:%d", constants.DashboardHost, constants.DashboardPort)
	dash := dashboard.New(constants.DashboardPort, displayPublicURL, t.Logger(), t.GetLogPath())
	dashStarted := false
	dashToken := ""
	dashboardDisplayURL := "unavailable"
	if err := dash.Start(); err != nil {
		PrintHint("Dashboard unavailable: " + err.Error())
	} else {
		dashStarted = true
		dashToken = dash.AuthToken()
		t.SetDashboard(dash)
		dashboardDisplayURL = dashboardURLWithToken(baseDashboardURL, dashToken)
	}
	if dashStarted {
		defer func() { _ = dash.Stop() }()
	}

	// Assign callbacks before Process starts to avoid data races.
	t.SetLogCallback(func(string) {})
	if dashStarted {
		t.SetSecurityCallback(func(msg string) {
			dash.AddSecurityEvent(parseSecurityEvent(msg, time.Now()))
		})
	} else {
		t.SetSecurityCallback(func(string) {})
	}

	errCh := make(chan error, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				errCh <- fmt.Errorf("tunnel error: %v", r)
			}
		}()
		errCh <- t.Process()
	}()

	StartTUI(TUIOptions{
		Tunnel:              t,
		PublicURL:           displayPublicURL,
		MagicURL:            displayMagicURL,
		DashboardDisplayURL: dashboardDisplayURL,
		DashboardPollURL:    baseDashboardURL,
		DashboardToken:      dashToken,
		DashboardAvailable:  dashStarted,
		ExpiresAt:           expiresAt,
		DurationDisplay:     durationDisplay,
		Errors:              errCh,
	})
}
