package client

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
)

const allowPlainHTTPEnv = "SSROK_ALLOW_HTTP"

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimSuffix(h, ".")
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func validateServerURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("invalid server URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("unsupported server URL scheme: %s", sanitizeLine(u.Scheme, 32))
	}
	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("server URL missing host")
	}
	if scheme == "http" && !isLoopbackHost(host) {
		if os.Getenv(allowPlainHTTPEnv) != "1" {
			return "", fmt.Errorf("refusing to send credentials over plain HTTP to %s; use https:// or set %s=1", sanitizeLine(host, 80), allowPlainHTTPEnv)
		}
		return fmt.Sprintf("Warning: using plain HTTP to %s; credentials are sent unencrypted", sanitizeLine(host, 80)), nil
	}
	return "", nil
}

func shouldFallbackToHTTPS(serverURL string, err error) bool {
	if err == nil {
		return false
	}
	u, parseErr := url.Parse(serverURL)
	if parseErr != nil || !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	var urlErr *url.Error
	return errors.As(err, &urlErr)
}

func upgradeHTTPToHTTPS(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(u.Scheme, "http") {
		return raw, nil
	}
	u.Scheme = "https"
	return u.String(), nil
}

func buildMagicURL(rawURL, token string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", err
	}
	if u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("server returned invalid tunnel URL")
	}
	query := u.Query()
	query.Set("token", token)
	u.RawQuery = query.Encode()
	return u.String(), nil
}

func stripPort8080(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	if u.Port() != "8080" {
		return u.String()
	}
	host := u.Hostname()
	if strings.Contains(host, ":") {
		u.Host = "[" + host + "]"
	} else {
		u.Host = host
	}
	return u.String()
}

func dashboardURLWithToken(base, token string) string {
	u, err := url.Parse(base)
	if err != nil {
		return base
	}
	if token != "" {
		query := u.Query()
		query.Set("token", token)
		u.RawQuery = query.Encode()
	}
	return u.String()
}
