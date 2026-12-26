package utils

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"ssrok/internal/constants"
	"ssrok/internal/types"
)

const (
	registerTimeout         = 10 * time.Second
	maxRegisterErrorBody    = 4 * 1024
	maxRegisterResponseBody = 64 * 1024
	maxRegisterErrorDisplay = 512
)

func RegisterTunnel(serverURL string, config types.ConfigRequest, skipTLSVerify bool) (*types.ConfigResponse, error) {
	jsonData, err := json.Marshal(config)
	if err != nil {
		return nil, err
	}

	base, err := url.Parse(serverURL)
	if err != nil {
		return nil, fmt.Errorf("invalid server URL: %w", err)
	}
	if base.Scheme != "http" && base.Scheme != "https" {
		return nil, fmt.Errorf("unsupported server URL scheme: %s", base.Scheme)
	}
	if base.Host == "" {
		return nil, fmt.Errorf("server URL missing host")
	}
	base.Path = strings.TrimRight(base.Path, "/") + constants.EndpointRegister
	base.RawQuery = ""

	req, err := http.NewRequest(http.MethodPost, base.String(), bytes.NewReader(jsonData))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: registerTimeout}
	if skipTLSVerify {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
		client.Transport = transport
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxRegisterErrorBody))
		if msg := sanitizeServerBody(body, maxRegisterErrorDisplay); msg != "" {
			return nil, fmt.Errorf("server returned status %d: %s", resp.StatusCode, msg)
		}
		return nil, fmt.Errorf("server returned status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRegisterResponseBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxRegisterResponseBody {
		return nil, fmt.Errorf("register response too large")
	}

	var result types.ConfigResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}

	return &result, nil
}

func sanitizeServerBody(body []byte, maxLen int) string {
	var b strings.Builder
	for _, r := range string(body) {
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			continue
		}
		b.WriteRune(r)
	}

	cleaned := strings.Join(strings.Fields(b.String()), " ")
	if len(cleaned) <= maxLen {
		return cleaned
	}

	cut := maxLen
	for cut > 0 && !utf8.RuneStart(cleaned[cut]) {
		cut--
	}
	return cleaned[:cut] + "..."
}
