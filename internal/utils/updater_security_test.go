package utils

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ssrok/internal/constants"
)

func TestValidateDownloadURLOfficialAllowlist(t *testing.T) {
	valid := []string{
		"https://github.com/selcuksarikoz/ssrok/releases/download/v0.2.0/ssrok-linux-amd64",
		"https://github.com/selcuksarikoz/ssrok/releases/download/v0.2.0/ssrok-darwin-arm64",
	}
	for _, rawURL := range valid {
		if err := validateDownloadURL(rawURL); err != nil {
			t.Errorf("validateDownloadURL(%q) unexpected error: %v", rawURL, err)
		}
	}

	invalid := []string{
		"http://github.com/selcuksarikoz/ssrok/releases/download/v0.2.0/ssrok-linux-amd64",
		"https://github.com.evil.com/selcuksarikoz/ssrok/releases/download/v0.2.0/ssrok",
		"https://evil.com/selcuksarikoz/ssrok/releases/download/v0.2.0/ssrok",
		"https://github.com/attacker/ssrok/releases/download/v0.2.0/ssrok",
		"https://github.com/selcuksarikoz/ssrok/archive/refs/heads/main.zip",
		"file:///etc/passwd",
	}
	for _, rawURL := range invalid {
		if err := validateDownloadURL(rawURL); err == nil {
			t.Errorf("validateDownloadURL(%q) expected error", rawURL)
		}
	}
}

func TestValidateRedirectURL(t *testing.T) {
	valid := []string{
		"https://github.com/selcuksarikoz/ssrok/releases/download/v0.2.0/ssrok-linux-amd64",
		"https://objects.githubusercontent.com/github-production-release-asset/123/456",
		"https://release-assets.githubusercontent.com/some/asset",
	}
	for _, rawURL := range valid {
		if err := validateRedirectURL(rawURL); err != nil {
			t.Errorf("validateRedirectURL(%q) unexpected error: %v", rawURL, err)
		}
	}

	invalid := []string{
		"http://objects.githubusercontent.com/asset",
		"https://evil.com/asset",
		"https://github.com/attacker/ssrok/releases/download/v1/ssrok",
	}
	for _, rawURL := range invalid {
		if err := validateRedirectURL(rawURL); err == nil {
			t.Errorf("validateRedirectURL(%q) expected error", rawURL)
		}
	}
}

func TestChecksumVerification(t *testing.T) {
	sum := sha256.Sum256([]byte("hello"))
	expected := hex.EncodeToString(sum[:])
	if expected != "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" {
		t.Fatalf("unexpected test fixture hash: %s", expected)
	}

	normalized, err := normalizeSHA256(" SHA256:" + strings.ToUpper(expected) + " ")
	if err != nil || normalized != expected {
		t.Fatalf("normalizeSHA256() = (%q, %v), want (%q, nil)", normalized, err, expected)
	}
	if err := verifyChecksumSum(sum[:], expected); err != nil {
		t.Fatalf("verifyChecksumSum() unexpected error: %v", err)
	}
	if err := verifyChecksumSum(sum[:], strings.Repeat("0", 64)); err == nil {
		t.Fatal("expected checksum mismatch error")
	}
	if _, err := normalizeSHA256("not-a-checksum"); err == nil {
		t.Fatal("expected invalid checksum error")
	}
	if _, err := normalizeSHA256(strings.Repeat("z", 64)); err == nil {
		t.Fatal("expected invalid hex checksum error")
	}
}

func TestChecksumForLookup(t *testing.T) {
	sum := strings.Repeat("a", 64)
	info := &VersionInfo{
		Checksums: map[string]string{"linux-amd64": sum},
		SHA256:    map[string]string{"darwin/arm64": strings.Repeat("b", 64)},
	}
	if got := checksumFor(info, "linux", "amd64"); got != sum {
		t.Errorf("checksumFor linux/amd64 = %q, want %q", got, sum)
	}
	if got := checksumFor(info, "darwin", "arm64"); got != strings.Repeat("b", 64) {
		t.Errorf("checksumFor darwin/arm64 = %q", got)
	}
	if got := checksumFor(info, "windows", "amd64"); got != "" {
		t.Errorf("checksumFor windows/amd64 = %q, want empty", got)
	}
	if got := checksumFor(nil, "linux", "amd64"); got != "" {
		t.Errorf("checksumFor(nil) = %q, want empty", got)
	}
}

func TestVersionInfoJSONParsesWithoutChecksums(t *testing.T) {
	legacy := `{"version":"0.2.0","downloads":{"linux":{"amd64":"https://example.com/ssrok"}}}`
	var info VersionInfo
	if err := json.Unmarshal([]byte(legacy), &info); err != nil {
		t.Fatalf("legacy JSON failed to parse: %v", err)
	}
	if info.Downloads["linux"]["amd64"] != "https://example.com/ssrok" {
		t.Fatalf("unexpected downloads: %+v", info.Downloads)
	}
	if checksumFor(&info, "linux", "amd64") != "" {
		t.Fatal("expected no checksum for legacy metadata")
	}

	withChecksum := `{"version":"0.2.1","downloads":{},"checksums":{"linux-amd64":"` + strings.Repeat("c", 64) + `"}}`
	if err := json.Unmarshal([]byte(withChecksum), &info); err != nil {
		t.Fatalf("JSON with checksums failed to parse: %v", err)
	}
	if got := checksumFor(&info, "linux", "amd64"); got != strings.Repeat("c", 64) {
		t.Fatalf("checksumFor = %q", got)
	}
}

func TestValidateBinaryFormat(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		goos string
		name string
		data []byte
	}{
		{"linux", "elf", []byte{0x7f, 'E', 'L', 'F', 0x02}},
		{"windows", "pe", []byte{'M', 'Z', 0x90, 0x00}},
		{"darwin", "macho", []byte{0xcf, 0xfa, 0xed, 0xfe, 0x00}},
	}
	for _, tc := range cases {
		path := filepath.Join(dir, tc.name)
		if err := os.WriteFile(path, tc.data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := validateBinaryFormat(path, tc.goos); err != nil {
			t.Errorf("validateBinaryFormat(%s) unexpected error: %v", tc.goos, err)
		}
	}

	badPath := filepath.Join(dir, "bad")
	if err := os.WriteFile(badPath, []byte("#!/bin/sh\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := validateBinaryFormat(badPath, "linux"); err == nil {
		t.Fatal("expected invalid binary format error")
	}
	shortPath := filepath.Join(dir, "short")
	if err := os.WriteFile(shortPath, []byte{'M'}, 0600); err != nil {
		t.Fatal(err)
	}
	if err := validateBinaryFormat(shortPath, "windows"); err == nil {
		t.Fatal("expected short binary error")
	}
	if err := validateBinaryFormat(badPath, "plan9"); err == nil {
		t.Fatal("expected unsupported OS error")
	}
}

func TestVersionMetadataHasChecksums(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "version.json"))
	if err != nil {
		t.Fatalf("read version.json: %v", err)
	}
	var info VersionInfo
	if err := json.Unmarshal(data, &info); err != nil {
		t.Fatalf("parse version.json: %v", err)
	}
	if info.Version != constants.Version {
		t.Fatalf("version.json version %q != constants.Version %q", info.Version, constants.Version)
	}
	for _, platform := range []struct {
		goos string
		arch string
	}{
		{"darwin", "arm64"},
		{"darwin", "amd64"},
		{"linux", "arm64"},
		{"linux", "amd64"},
		{"windows", "amd64"},
	} {
		checksum := checksumFor(&info, platform.goos, platform.arch)
		if checksum == "" {
			t.Errorf("version.json missing checksum for %s-%s", platform.goos, platform.arch)
			continue
		}
		if _, err := normalizeSHA256(checksum); err != nil {
			t.Errorf("invalid checksum for %s-%s: %v", platform.goos, platform.arch, err)
		}
	}
}

func TestGetRemoteVersionRejectsNonHTTPS(t *testing.T) {
	setupUpdateCacheEnv(t)
	original := constants.VersionCheckURL
	constants.VersionCheckURL = "http://example.com/version.json"
	t.Cleanup(func() { constants.VersionCheckURL = original })
	waitForRefreshCleanup(t)

	if _, err := GetRemoteVersion(); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("expected https enforcement error, got %v", err)
	}
	if CheckForUpdate() {
		t.Fatal("CheckForUpdate should return false on invalid URL with no cache")
	}
	updateRefreshWG.Wait()
}

func setupUpdateCacheEnv(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, ".cache"))
	return home
}

func waitForRefreshCleanup(t *testing.T) {
	t.Helper()
	t.Cleanup(func() { updateRefreshWG.Wait() })
}

func writeTestCache(t *testing.T, entry updateCacheEntry) string {
	t.Helper()
	path, err := updateCachePath()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeUpdateCache(path, entry); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestIsUpdateCacheFresh(t *testing.T) {
	now := time.Now()
	if !isUpdateCacheFresh(updateCacheEntry{CheckedAt: now.Add(-time.Hour), Version: "1.0.0"}, now) {
		t.Fatal("expected recent cache entry to be fresh")
	}
	if isUpdateCacheFresh(updateCacheEntry{CheckedAt: now.Add(-updateCacheTTL), Version: "1.0.0"}, now) {
		t.Fatal("expected entry at TTL boundary to be expired")
	}
	if isUpdateCacheFresh(updateCacheEntry{CheckedAt: now.Add(time.Minute), Version: "1.0.0"}, now) {
		t.Fatal("expected future-dated entry to be treated as stale")
	}
	if isUpdateCacheFresh(updateCacheEntry{CheckedAt: now, Version: ""}, now) {
		t.Fatal("expected empty version to be stale")
	}
	if isUpdateCacheFresh(updateCacheEntry{Version: "1.0.0"}, now) {
		t.Fatal("expected zero timestamp to be stale")
	}
}

func TestCheckForUpdateFreshCacheHit(t *testing.T) {
	setupUpdateCacheEnv(t)
	original := constants.VersionCheckURL
	constants.VersionCheckURL = "http://127.0.0.1:1/version.json"
	t.Cleanup(func() { constants.VersionCheckURL = original })
	waitForRefreshCleanup(t)

	writeTestCache(t, updateCacheEntry{CheckedAt: time.Now().Add(-time.Hour), Version: "999.0.0"})

	start := time.Now()
	if !CheckForUpdate() {
		t.Fatal("expected fresh cache to report newer version")
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("fresh cache check took too long: %v", elapsed)
	}
	if updateRefreshInFlight.Load() {
		t.Fatal("fresh cache should not schedule a background refresh")
	}
}

func TestCheckForUpdateStaleCacheReturnsImmediately(t *testing.T) {
	setupUpdateCacheEnv(t)
	original := constants.VersionCheckURL
	constants.VersionCheckURL = "http://127.0.0.1:1/version.json"
	t.Cleanup(func() { constants.VersionCheckURL = original })
	waitForRefreshCleanup(t)

	path := writeTestCache(t, updateCacheEntry{
		CheckedAt: time.Now().Add(-updateCacheTTL - time.Hour),
		Version:   "999.0.0",
	})

	start := time.Now()
	if !CheckForUpdate() {
		t.Fatal("expected stale cache result to be returned")
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("stale cache check blocked: %v", elapsed)
	}
	updateRefreshWG.Wait()
	if updateRefreshInFlight.Load() {
		t.Fatal("background refresh flag was not cleared")
	}
	entry, ok := readUpdateCache(path)
	if !ok || entry.Version != "999.0.0" {
		t.Fatalf("stale cache unexpectedly changed: %+v ok=%v", entry, ok)
	}
}

func TestCheckForUpdateCorruptOrInvalidCache(t *testing.T) {
	setupUpdateCacheEnv(t)
	original := constants.VersionCheckURL
	constants.VersionCheckURL = "http://127.0.0.1:1/version.json"
	t.Cleanup(func() { constants.VersionCheckURL = original })
	waitForRefreshCleanup(t)

	path, err := updateCachePath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	corruptValues := []string{
		"not-json",
		`{"version":"","checked_at":"2026-01-01T00:00:00Z"}`,
		`{"version":"999.0.0","checked_at":"0001-01-01T00:00:00Z"}`,
		`[]`,
	}
	for _, content := range corruptValues {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if CheckForUpdate() {
			t.Fatalf("corrupt cache %q should return false", content)
		}
		if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
			t.Fatalf("corrupt cache check blocked: %v", elapsed)
		}
		updateRefreshWG.Wait()
	}
}

func TestCheckForUpdateNonBlockingBackgroundRefresh(t *testing.T) {
	setupUpdateCacheEnv(t)
	origURL := constants.VersionCheckURL
	origTransport := http.DefaultTransport

	started := make(chan struct{})
	release := make(chan struct{})
	var startedOnce sync.Once
	var releaseOnce sync.Once
	releaseServer := func() { releaseOnce.Do(func() { close(release) }) }
	var hits int32

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		startedOnce.Do(func() { close(started) })
		<-release
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version":   "999.0.0",
			"downloads": map[string]any{},
		})
	}))
	t.Cleanup(srv.Close)

	constants.VersionCheckURL = srv.URL + "/version.json"
	t.Cleanup(func() { constants.VersionCheckURL = origURL })

	http.DefaultTransport = srv.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = origTransport })

	waitForRefreshCleanup(t)
	t.Cleanup(releaseServer)

	start := time.Now()
	if CheckForUpdate() {
		t.Fatal("missing cache should return false before background refresh completes")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("CheckForUpdate blocked on network: %v", elapsed)
	}

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("background refresh did not start")
	}
	releaseServer()
	updateRefreshWG.Wait()

	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("background refresh requests = %d, want 1", got)
	}
	path, err := updateCachePath()
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := readUpdateCache(path)
	if !ok || entry.Version != "999.0.0" {
		t.Fatalf("background refresh did not populate cache: %+v ok=%v", entry, ok)
	}

	start = time.Now()
	if !CheckForUpdate() {
		t.Fatal("fresh cache should report new version")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("fresh cache check blocked: %v", elapsed)
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("fresh cache triggered extra network request: hits=%d", got)
	}
}

func TestUpdateCachePermissionsAndAtomicWrite(t *testing.T) {
	setupUpdateCacheEnv(t)
	waitForRefreshCleanup(t)

	path, err := updateCachePath()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("old-content"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}

	want := updateCacheEntry{
		CheckedAt: time.Now().UTC().Truncate(time.Second),
		Version:   "1.2.3",
	}
	if err := writeUpdateCache(path, want); err != nil {
		t.Fatalf("writeUpdateCache() error = %v", err)
	}

	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0700 {
		t.Errorf("cache dir perm = %o, want 0700", dirInfo.Mode().Perm())
	}
	fileInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fileInfo.Mode().Perm() != 0600 {
		t.Errorf("cache file perm = %o, want 0600", fileInfo.Mode().Perm())
	}
	got, ok := readUpdateCache(path)
	if !ok {
		t.Fatal("written cache could not be read")
	}
	if got.Version != want.Version || !got.CheckedAt.Equal(want.CheckedAt) {
		t.Fatalf("cache round trip = %+v, want %+v", got, want)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
		t.Fatalf("unexpected files left in cache dir: %v", entries)
	}
}
