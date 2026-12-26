package utils

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"ssrok/internal/constants"
)

type VersionInfo struct {
	Version   string                       `json:"version"`
	Downloads map[string]map[string]string `json:"downloads"`
	Checksums map[string]string            `json:"checksums,omitempty"`
	SHA256    map[string]string            `json:"sha256,omitempty"`
}

const (
	updateRequestTimeout  = 10 * time.Second
	startupUpdateTimeout  = 3 * time.Second
	updateDownloadTimeout = 5 * time.Minute
	maxVersionInfoSize    = 64 * 1024
	maxUpdateBinarySize   = 100 * 1024 * 1024
	updateCacheTTL        = 12 * time.Hour
	maxUpdateCacheSize    = 4096
)

func GetCurrentVersion() string {
	return constants.Version
}
func GetRemoteVersion() (*VersionInfo, error) {
	return fetchVersionInfo(constants.VersionCheckURL, updateRequestTimeout)
}
func fetchVersionInfo(rawURL string, timeout time.Duration) (*VersionInfo, error) {
	u, err := url.Parse(rawURL)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return nil, fmt.Errorf("version check URL must use https")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create version request: %w", err)
	}
	resp, err := newUpdateHTTPClient(timeout).Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch version info: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("version check returned status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxVersionInfoSize+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read version info: %w", err)
	}
	if len(body) > maxVersionInfoSize {
		return nil, fmt.Errorf("version info response too large")
	}
	var info VersionInfo
	if err := json.Unmarshal(body, &info); err != nil {
		return nil, fmt.Errorf("failed to parse version JSON: %w", err)
	}
	return &info, nil
}
func newUpdateHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			return validateRedirectURL(req.URL.String())
		},
	}
}
func IsNewerVersion(remoteVersion string) bool {
	return compareVersions(constants.Version, remoteVersion) < 0
}
func compareVersions(current, remote string) int {
	cParts := strings.Split(strings.TrimPrefix(current, "v"), ".")
	rParts := strings.Split(strings.TrimPrefix(remote, "v"), ".")
	for i := 0; i < len(cParts) && i < len(rParts); i++ {
		var c, r int
		fmt.Sscanf(cParts[i], "%d", &c)
		fmt.Sscanf(rParts[i], "%d", &r)
		if c < r {
			return -1
		}
		if c > r {
			return 1
		}
	}
	return 0
}
func failUpdate(format string, args ...any) {
	fmt.Printf("  %s"+format+"%s\n", append([]any{constants.ColorRed}, append(args, constants.ColorReset)...)...)
	os.Exit(1)
}
func runCommand(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr, cmd.Stdin = os.Stdout, os.Stderr, os.Stdin
	return cmd.Run()
}
func RunUpdate() {
	fmt.Printf("  Current version: %s\n", constants.Version)
	fmt.Println("  Checking for updates...")
	remoteInfo, err := GetRemoteVersion()
	if err != nil {
		failUpdate("Failed to check for updates: %s", err.Error())
	}
	fmt.Printf("  Latest version: %s\n", remoteInfo.Version)
	if !IsNewerVersion(remoteInfo.Version) {
		fmt.Printf("  %sYou are running the latest version!%s\n", constants.ColorGreen, constants.ColorReset)
		os.Exit(0)
	}
	fmt.Printf("  %sNew version available! Updating...%s\n", constants.ColorCyan, constants.ColorReset)
	runOSUpdate(remoteInfo)
}
func runOSUpdate(info *VersionInfo) {
	goos, arch := runtime.GOOS, runtime.GOARCH
	platforms, ok := info.Downloads[goos]
	if !ok {
		failUpdate("Unsupported OS: %s", goos)
	}
	if goos == "windows" {
		arch = "amd64"
	}
	downloadURL := platforms[arch]
	if downloadURL == "" {
		failUpdate("No download available for %s/%s", goos, arch)
	}
	if err := validateDownloadURL(downloadURL); err != nil {
		failUpdate("Refusing untrusted download URL: %s", err.Error())
	}
	fmt.Printf("  Downloading from: %s\n", downloadURL)
	if goos == "darwin" {
		runBrewUpdate(info.Version)
	} else {
		runCurlUpdate(downloadURL, goos, checksumFor(info, goos, arch))
	}
}
func runBrewUpdate(newVersion string) {
	fmt.Println("  Running: brew upgrade ssrok")
	if err := runCommand("brew", "upgrade", "ssrok"); err != nil {
		fmt.Printf("  %sBrew upgrade failed, trying install...%s\n", constants.ColorYellow, constants.ColorReset)
		if err := runCommand("brew", "install", "ssrok"); err != nil {
			failUpdate("Failed to install via brew")
		}
	}
	fmt.Println()
	fmt.Printf("  %sUpdate to v%s complete!%s\n", constants.ColorGreen, newVersion, constants.ColorReset)
	os.Exit(0)
}
func runCurlUpdate(rawURL, goos, expectedChecksum string) {
	fmt.Println("  Downloading to a secure temporary file...")
	if expectedChecksum == "" {
		fmt.Printf("  %sWarning: no checksum in version metadata; cannot verify checksum/signature%s\n", constants.ColorYellow, constants.ColorReset)
	} else {
		fmt.Println("  Verifying SHA-256 checksum...")
	}
	tmpFile, err := downloadToTempFile(rawURL, goos, expectedChecksum)
	if err != nil {
		failUpdate("Download failed: %s", err.Error())
	}
	fmt.Println()
	fmt.Printf("  %sDownload complete!%s\n", constants.ColorGreen, constants.ColorReset)
	fmt.Printf("  Binary saved to: %s\n", tmpFile)
	fmt.Println("  Move it to your PATH to use the new version.")
	os.Exit(0)
}
func downloadToTempFile(rawURL, goos, expectedChecksum string) (string, error) {
	if err := validateDownloadURL(rawURL); err != nil {
		return "", err
	}
	resp, err := newUpdateHTTPClient(updateDownloadTimeout).Get(rawURL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("bad status: %s", resp.Status)
	}
	tmp, err := os.CreateTemp("", "ssrok-update-*")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	keep := false
	defer func() {
		tmp.Close()
		if !keep {
			os.Remove(tmpPath)
		}
	}()
	hasher := sha256.New()
	written, err := io.Copy(io.MultiWriter(tmp, hasher), io.LimitReader(resp.Body, maxUpdateBinarySize+1))
	if err != nil {
		return "", err
	}
	if written > maxUpdateBinarySize {
		return "", fmt.Errorf("download exceeds maximum allowed size")
	}
	if err := tmp.Sync(); err != nil {
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if expectedChecksum != "" {
		if err := verifyChecksumSum(hasher.Sum(nil), expectedChecksum); err != nil {
			return "", err
		}
	}
	if err := validateBinaryFormat(tmpPath, goos); err != nil {
		return "", err
	}
	if err := os.Chmod(tmpPath, 0700); err != nil {
		return "", err
	}
	keep = true
	return tmpPath, nil
}
func validateBinaryFormat(path, goos string) error {
	magics := map[string][]string{
		"linux":   {"\x7fELF"},
		"windows": {"MZ"},
		"darwin":  {"\xfe\xed\xfa\xce", "\xce\xfa\xed\xfe", "\xfe\xed\xfa\xcf", "\xcf\xfa\xed\xfe", "\xca\xfe\xba\xbe", "\xbe\xba\xfe\xca"},
	}
	allowed, ok := magics[goos]
	if !ok {
		return fmt.Errorf("unsupported OS: %s", goos)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	header := make([]byte, 4)
	n, _ := io.ReadFull(f, header)
	h := string(header[:n])
	for _, magic := range allowed {
		if strings.HasPrefix(h, magic) {
			return nil
		}
	}
	return fmt.Errorf("downloaded file is not a valid %s binary", goos)
}
func checksumFor(info *VersionInfo, goos, arch string) string {
	if info == nil {
		return ""
	}
	keys := []string{goos + "-" + arch, goos + "/" + arch, goos + "_" + arch, goos + "." + arch}
	for _, m := range []map[string]string{info.Checksums, info.SHA256} {
		for _, key := range keys {
			if v := strings.TrimSpace(m[key]); v != "" {
				return v
			}
		}
	}
	return ""
}
func normalizeSHA256(value string) (string, error) {
	v := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(value)), "sha256:")
	if len(v) != 64 {
		return "", fmt.Errorf("checksum must be 64 hex characters")
	}
	if _, err := hex.DecodeString(v); err != nil {
		return "", fmt.Errorf("invalid checksum hex: %w", err)
	}
	return v, nil
}
func verifyChecksumSum(sum []byte, expected string) error {
	exp, err := normalizeSHA256(expected)
	if err != nil {
		return err
	}
	actual := hex.EncodeToString(sum)
	if subtle.ConstantTimeCompare([]byte(actual), []byte(exp)) != 1 {
		return fmt.Errorf("checksum mismatch: expected %s, got %s", exp, actual)
	}
	return nil
}
