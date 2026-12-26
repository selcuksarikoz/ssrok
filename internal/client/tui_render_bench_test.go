package client

import (
	"io"
	"sync/atomic"
	"testing"
	"time"

	"ssrok/internal/tunnel"
)

const maxRenderAllocsPerFrame = 256

func newBenchmarkRenderer(out io.Writer, ansi bool, width, height int) (*tuiRenderer, *tuiState, *tunnel.Tunnel, time.Time) {
	now := time.Unix(1700000000, 0)
	tun := &tunnel.Tunnel{
		BytesIn:     1024 * 1024,
		BytesOut:    512 * 1024,
		TotalReqs:   42,
		ActiveConns: 3,
		Blocked:     1,
		RateLimited: 2,
	}
	opts := TUIOptions{
		Tunnel:              tun,
		PublicURL:           "https://example.com/public/abcdef",
		MagicURL:            "https://example.com/magic?token=abcdef0123456789",
		DashboardDisplayURL: "http://127.0.0.1:31331/?token=dashboardtoken",
		DurationDisplay:     "1 hour",
		ExpiresAt:           now.Add(time.Hour),
	}
	state := newTUIState(opts, ansi, ansi, width, height)
	return newTUIRenderer(out, state), state, tun, now
}

func BenchmarkBuildFrame(b *testing.B) {
	_, state, _, now := newBenchmarkRenderer(io.Discard, true, 120, 40)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		frame := buildFrame(state, now, int64(i%10))
		if len(frame.lines) == 0 {
			b.Fatal("empty frame")
		}
	}
}

func BenchmarkTUIRendererFull(b *testing.B) {
	r, _, _, now := newBenchmarkRenderer(io.Discard, true, 120, 40)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.Render(now, int64(i%10), true)
	}
}

func BenchmarkTUIRendererPartialUpdate(b *testing.B) {
	r, _, tun, now := newBenchmarkRenderer(io.Discard, true, 120, 40)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		atomic.StoreInt64(&tun.BytesIn, int64(i+1))
		r.Render(now, 0, false)
	}
}

func BenchmarkTUIRendererUnchanged(b *testing.B) {
	r, _, _, now := newBenchmarkRenderer(io.Discard, true, 120, 40)
	r.Render(now, 0, true)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.Render(now, 0, false)
	}
}

func BenchmarkTUIRendererPlain(b *testing.B) {
	r, _, tun, now := newBenchmarkRenderer(io.Discard, false, 80, 24)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		atomic.StoreInt64(&tun.BytesIn, int64(i+1))
		r.Render(now, 0, true)
	}
}

func TestRendererRenderAllocationsBounded(t *testing.T) {
	cases := []struct {
		name      string
		width     int
		height    int
		ansi      bool
		forceFull bool
	}{
		{"full_ansi", 120, 40, true, true},
		{"partial_ansi", 120, 40, true, false},
		{"plain", 80, 24, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, _, tun, now := newBenchmarkRenderer(io.Discard, tc.ansi, tc.width, tc.height)
			r.Render(now, 0, true)
			allocs := testing.AllocsPerRun(50, func() {
				if !tc.forceFull {
					atomic.AddInt64(&tun.BytesIn, 1)
				}
				r.Render(now, 0, tc.forceFull)
			})
			if allocs <= 0 {
				t.Fatalf("expected non-zero allocations for render, got %v", allocs)
			}
			if allocs > maxRenderAllocsPerFrame {
				t.Fatalf("render allocated %.1f objects/frame, want <= %d", allocs, maxRenderAllocsPerFrame)
			}
		})
	}
}
