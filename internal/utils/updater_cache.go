package utils

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"ssrok/internal/constants"
)

type updateCacheEntry struct {
	CheckedAt time.Time `json:"checked_at"`
	Version   string    `json:"version"`
}

var (
	updateRefreshInFlight atomic.Bool
	updateRefreshWG       sync.WaitGroup
)

func updateCachePath() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, constants.AppName, "update-check.json"), nil
}

func isUpdateCacheFresh(entry updateCacheEntry, now time.Time) bool {
	age := now.Sub(entry.CheckedAt)
	return entry.Version != "" && !entry.CheckedAt.IsZero() && age >= 0 && age < updateCacheTTL
}

func readUpdateCache(path string) (updateCacheEntry, bool) {
	f, err := os.Open(path)
	if err != nil {
		return updateCacheEntry{}, false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxUpdateCacheSize+1))
	if err != nil || len(data) > maxUpdateCacheSize {
		return updateCacheEntry{}, false
	}
	var entry updateCacheEntry
	if err := json.Unmarshal(data, &entry); err != nil || entry.Version == "" || entry.CheckedAt.IsZero() {
		return updateCacheEntry{}, false
	}
	return entry, true
}

func writeUpdateCache(path string, entry updateCacheEntry) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return err
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".update-check-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	keep := false
	defer func() {
		tmp.Close()
		if !keep {
			os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	keep = true
	return nil
}

func scheduleUpdateRefresh() {
	if !updateRefreshInFlight.CompareAndSwap(false, true) {
		return
	}
	updateRefreshWG.Add(1)
	go func() {
		defer updateRefreshWG.Done()
		defer updateRefreshInFlight.Store(false)
		info, err := fetchVersionInfo(constants.VersionCheckURL, startupUpdateTimeout)
		if err != nil {
			return
		}
		path, err := updateCachePath()
		if err != nil {
			return
		}
		_ = writeUpdateCache(path, updateCacheEntry{CheckedAt: time.Now().UTC(), Version: info.Version})
	}()
}

func CheckForUpdate() bool {
	path, err := updateCachePath()
	if err != nil {
		return false
	}
	entry, ok := readUpdateCache(path)
	if ok && isUpdateCacheFresh(entry, time.Now()) {
		return IsNewerVersion(entry.Version)
	}
	scheduleUpdateRefresh()
	return ok && IsNewerVersion(entry.Version)
}
