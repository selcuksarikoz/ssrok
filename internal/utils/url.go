package utils

import (
	"fmt"
	"net/url"
	"os"
	"strings"

	"ssrok/internal/constants"
)

// IsStaticAsset checks if the path is a static asset (CSS, JS, images, etc.)
func IsStaticAsset(path string) bool {
	lowerPath := strings.ToLower(path)
	for _, ext := range constants.StaticAssetExtensions {
		if strings.HasSuffix(lowerPath, ext) {
			return true
		}
	}
	return false
}

// NormalizeServerURL trims trailing slashes and validates the scheme.
// skipTLSVerify is opt-in only via SSROK_INSECURE_TLS=1 and applies to https URLs.
func NormalizeServerURL(serverURL string) (string, bool) {
	raw := strings.TrimSpace(serverURL)
	raw = strings.TrimSuffix(raw, "/")

	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw, false
	}

	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" {
		return raw, false
	}

	u.Path = strings.TrimSuffix(u.Path, "/")
	normalized := u.String()

	skipTLSVerify := u.Scheme == "https" && os.Getenv("SSROK_INSECURE_TLS") == "1"
	return normalized, skipTLSVerify
}

// ConstructWSURL builds the WebSocket URL from the base URL and session details
func ConstructWSURL(respURL, token, uuid string) string {
	raw := strings.TrimSpace(respURL)
	if !strings.Contains(raw, "://") {
		raw = "ws://" + raw
	}

	u, err := url.Parse(raw)
	if err != nil {
		return respURL
	}

	switch strings.ToLower(u.Scheme) {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	case "ws", "wss":
		u.Scheme = strings.ToLower(u.Scheme)
	default:
		u.Scheme = "ws"
	}

	if uuid == "" {
		uuid = ExtractUUID(respURL)
	}

	if uuid != "" {
		suffix := "/" + uuid
		if u.Path == suffix {
			u.Path = "/ws" + suffix
		} else if strings.HasSuffix(u.Path, suffix) && !strings.HasSuffix(u.Path, "/ws"+suffix) {
			u.Path = strings.TrimSuffix(u.Path, suffix) + "/ws" + suffix
		}
	}

	query := u.Query()
	query.Set("token", token)
	u.RawQuery = query.Encode()

	return u.String()
}

const trustedRepoDownloadPrefix = "/selcuksarikoz/ssrok/releases/download/"

var allowedUpdateHosts = map[string]struct{}{
	"github.com": {}, "raw.githubusercontent.com": {},
	"objects.githubusercontent.com": {}, "release-assets.githubusercontent.com": {},
	"github-releases.githubusercontent.com": {},
}

func validateDownloadURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid download URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("download URL must use https")
	}
	if strings.ToLower(u.Hostname()) != "github.com" {
		return fmt.Errorf("download URL host not allowed: %s", u.Hostname())
	}
	if !strings.HasPrefix(u.Path, trustedRepoDownloadPrefix) {
		return fmt.Errorf("download URL is outside the official release path")
	}
	return nil
}

func validateRedirectURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil || !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("redirect URL must use https")
	}
	host := strings.ToLower(u.Hostname())
	if _, ok := allowedUpdateHosts[host]; !ok {
		return fmt.Errorf("redirect host not allowed: %s", host)
	}
	if host == "github.com" && !strings.HasPrefix(u.Path, trustedRepoDownloadPrefix) {
		return fmt.Errorf("redirect URL is outside the official release path")
	}
	return nil
}
