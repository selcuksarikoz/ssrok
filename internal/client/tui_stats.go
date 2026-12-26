package client

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"ssrok/internal/constants"
)

const (
	dashboardStatsInterval = 2 * time.Second
	dashboardStatsTimeout  = 2 * time.Second
	dashboardStatsTTL      = 5 * time.Second
	maxDashboardStatsBody  = 4096
)

type dashboardStats struct {
	ActiveRequests int64 `json:"active_requests"`
}

type dashboardStatsCache struct {
	value   int64
	updated time.Time
	ttl     time.Duration
}

func newDashboardStatsCache(ttl time.Duration) *dashboardStatsCache {
	return &dashboardStatsCache{ttl: ttl}
}

func (c *dashboardStatsCache) update(value int64, now time.Time) {
	if value < 0 {
		value = 0
	}
	c.value = value
	c.updated = now
}

func (c *dashboardStatsCache) active(now time.Time) int64 {
	if c == nil || c.updated.IsZero() || c.ttl <= 0 {
		return 0
	}
	if now.Sub(c.updated) > c.ttl {
		return 0
	}
	return c.value
}

func mergeActive(tunnelActive, dashActive int64) int64 {
	if dashActive > tunnelActive {
		return dashActive
	}
	return tunnelActive
}

func fetchDashboardActive(ctx context.Context, client *http.Client, baseURL, token string) (int64, error) {
	if client == nil {
		client = &http.Client{Timeout: dashboardStatsTimeout}
	}
	endpoint := strings.TrimRight(baseURL, "/") + "/api/stats"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, err
	}
	if token != "" {
		req.Header.Set(constants.DashboardAuthHeader, token)
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("dashboard stats status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDashboardStatsBody+1))
	if err != nil {
		return 0, err
	}
	if len(body) > maxDashboardStatsBody {
		return 0, fmt.Errorf("dashboard stats response too large")
	}

	var stats dashboardStats
	if err := json.Unmarshal(body, &stats); err != nil {
		return 0, err
	}
	if stats.ActiveRequests < 0 {
		return 0, nil
	}
	return stats.ActiveRequests, nil
}

func runStatsPoller(ctx context.Context, client *http.Client, baseURL, token string, interval time.Duration, out chan<- int64) {
	if interval <= 0 {
		interval = dashboardStatsInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			value, err := fetchDashboardActive(ctx, client, baseURL, token)
			if err != nil {
				continue
			}
			select {
			case out <- value:
			default:
			}
		}
	}
}
