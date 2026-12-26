package dashboard

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"ssrok/internal/constants"
	"ssrok/internal/types"
)

func waitForDashboardGoroutines(t *testing.T, max int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		got := runtime.NumGoroutine()
		if got <= max {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutine count %d exceeds bound %d after dashboard stop", got, max)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestDashboardRetentionBudgetBoundedUnderConcurrentProducers(t *testing.T) {
	t.Setenv(constants.DashboardCaptureBodiesEnv, "1")
	baselineG := runtime.NumGoroutine()
	d := New(0, "https://public.example", nil, "")
	stopped := false
	defer func() {
		if !stopped {
			_ = d.Stop()
		}
	}()

	body := `{"user":"alice","password":"retention-secret","data":"` +
		strings.Repeat("x", constants.DashboardMaxBodyBytes) + `"}`
	const (
		producers    = 4
		perProducer  = 80
		totalEntries = producers * perProducer
	)
	var wg sync.WaitGroup
	for p := 0; p < producers; p++ {
		wg.Add(1)
		go func(pid int) {
			defer wg.Done()
			for i := 0; i < perProducer; i++ {
				d.AddLog(types.HTTPLog{
					ID:         fmt.Sprintf("p%d-%d", pid, i),
					Method:     "POST",
					Path:       "/retention",
					StatusCode: 200,
					Request: types.RequestDetails{
						Headers: map[string][]string{"Authorization": {"Bearer secret"}},
						Body:    body,
					},
					Response: types.ResponseDetails{Body: body},
				})
			}
		}(p)
	}
	wg.Wait()

	d.mu.RLock()
	logCount := len(d.logs)
	retainedBytes := d.logBytes
	maxLogs := d.maxLogs
	maxBytes := d.maxLogBytes
	sum := 0
	for _, entry := range d.logs {
		sum += estimateLogBytes(entry)
	}
	d.mu.RUnlock()

	if logCount == 0 || logCount > maxLogs {
		t.Fatalf("retained logs = %d, want 1..%d", logCount, maxLogs)
	}
	if retainedBytes <= 0 || retainedBytes > maxBytes {
		t.Fatalf("retained bytes = %d, want 1..%d", retainedBytes, maxBytes)
	}
	if sum != retainedBytes {
		t.Fatalf("tracked bytes = %d, actual estimate = %d", retainedBytes, sum)
	}
	if logCount >= totalEntries {
		t.Fatalf("expected eviction under %d entries, retained %d", totalEntries, logCount)
	}
	if logCount >= maxLogs {
		t.Fatalf("expected byte budget eviction before log count cap, retained %d/%d", logCount, maxLogs)
	}

	if err := d.Stop(); err != nil {
		t.Fatalf("stop dashboard: %v", err)
	}
	stopped = true
	waitForDashboardGoroutines(t, baselineG+2, 2*time.Second)
}
