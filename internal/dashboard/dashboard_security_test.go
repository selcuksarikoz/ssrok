package dashboard

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"ssrok/internal/constants"
	"ssrok/internal/types"
	"ssrok/internal/ui"
)

func newStartedDashboard(t *testing.T) *Dashboard {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	d := New(port, "https://public.example", nil, "/tmp/ssrok-test.log")
	if err := d.Start(); err != nil {
		t.Fatalf("start dashboard: %v", err)
	}
	t.Cleanup(func() { _ = d.Stop() })
	return d
}

func dashboardBaseURL(d *Dashboard) string {
	return fmt.Sprintf("http://127.0.0.1:%d", d.port)
}

func doRequest(t *testing.T, client *http.Client, method, rawURL, token, cookie, origin string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, rawURL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if token != "" {
		req.Header.Set(constants.DashboardAuthHeader, token)
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request %s: %v", rawURL, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, string(body)
}

func TestDashboardAuthAndSecurityHeaders(t *testing.T) {
	d := newStartedDashboard(t)
	client := &http.Client{Timeout: 5 * time.Second}
	base := dashboardBaseURL(d)
	token := d.AuthToken()
	if len(token) < constants.DashboardTokenBytes {
		t.Fatalf("token too short: %d", len(token))
	}
	if token != d.AuthToken() {
		t.Fatal("token must be stable for a session")
	}
	other := New(0, "", nil, "")
	if other.AuthToken() == token {
		t.Fatal("tokens should differ per dashboard instance")
	}

	resp, _ := doRequest(t, client, http.MethodGet, base+"/api/logs", "", "", "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated api status = %d, want 401", resp.StatusCode)
	}
	resp, _ = doRequest(t, client, http.MethodGet, base+"/", "", "", "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated index status = %d, want 401", resp.StatusCode)
	}

	resp, body := doRequest(t, client, http.MethodGet, base+"/?token="+url.QueryEscape(token), "", "", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("index with token status = %d, want 200", resp.StatusCode)
	}
	if !strings.Contains(body, "ssrok") {
		t.Fatal("index body missing dashboard content")
	}
	csp := resp.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'self'", "frame-ancestors 'none'", "object-src 'none'"} {
		if !strings.Contains(csp, want) {
			t.Fatalf("CSP %q missing %q", csp, want)
		}
	}
	if got := resp.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options = %q, want DENY", got)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := resp.Header.Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("Referrer-Policy = %q, want no-referrer", got)
	}

	var authCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == constants.DashboardAuthCookieName {
			authCookie = c
		}
	}
	if authCookie == nil {
		t.Fatal("index response did not set auth cookie")
	}
	if !authCookie.HttpOnly {
		t.Fatal("auth cookie must be HttpOnly")
	}
	if authCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("auth cookie SameSite = %v, want Strict", authCookie.SameSite)
	}
	if authCookie.Value != token {
		t.Fatal("auth cookie value mismatch")
	}

	cookieHeader := authCookie.Name + "=" + authCookie.Value
	resp, _ = doRequest(t, client, http.MethodGet, base+"/", "", cookieHeader, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("index with cookie status = %d, want 200", resp.StatusCode)
	}
	resp, _ = doRequest(t, client, http.MethodGet, base+"/api/logs", "", cookieHeader, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("api with cookie status = %d, want 200", resp.StatusCode)
	}
	resp, _ = doRequest(t, client, http.MethodGet, base+"/api/logs", token, "", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("api with header status = %d, want 200", resp.StatusCode)
	}
	resp, _ = doRequest(t, client, http.MethodGet, base+"/api/logs?token="+url.QueryEscape(token), "", "", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("api with query token status = %d, want 200", resp.StatusCode)
	}
	resp, _ = doRequest(t, client, http.MethodGet, base+"/api/logs", "wrong-token", "", "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("api with bad token status = %d, want 401", resp.StatusCode)
	}
	resp, _ = doRequest(t, client, http.MethodGet, base+"/api/logs?token=wrong", "", cookieHeader, "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("api with bad query token and valid cookie status = %d, want 401", resp.StatusCode)
	}
}

func TestDashboardHostOriginRejection(t *testing.T) {
	d := newStartedDashboard(t)
	client := &http.Client{Timeout: 5 * time.Second}
	base := dashboardBaseURL(d)
	token := d.AuthToken()
	cookie := constants.DashboardAuthCookieName + "=" + token

	req, err := http.NewRequest(http.MethodGet, base+"/api/logs", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = fmt.Sprintf("evil.example:%d", d.port)
	req.Header.Set("Cookie", cookie)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("evil Host status = %d, want 403", resp.StatusCode)
	}

	badOrigins := []string{
		"http://evil.example",
		fmt.Sprintf("http://localhost:%d.evil.example", d.port),
		"null",
		"http://127.0.0.1:1",
	}
	for _, origin := range badOrigins {
		resp, _ := doRequest(t, client, http.MethodGet, base+"/api/logs", "", cookie, origin)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("origin %q status = %d, want 403", origin, resp.StatusCode)
		}
	}

	goodOrigins := []string{
		fmt.Sprintf("http://localhost:%d", d.port),
		fmt.Sprintf("http://127.0.0.1:%d", d.port),
	}
	for _, origin := range goodOrigins {
		resp, _ := doRequest(t, client, http.MethodGet, base+"/api/logs", "", cookie, origin)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("origin %q status = %d, want 200", origin, resp.StatusCode)
		}
	}
}

func TestDashboardStartReturnsBindError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	d := New(port, "", nil, "")
	if err := d.Start(); err == nil {
		_ = d.Stop()
		t.Fatal("Start should fail when port is already in use")
	}
	if err := d.Stop(); err != nil {
		t.Fatalf("Stop after failed Start: %v", err)
	}
}

func TestDashboardTemplateCachedAndConcurrent(t *testing.T) {
	d := newStartedDashboard(t)
	first, err := d.parseTemplates()
	if err != nil {
		t.Fatalf("parseTemplates: %v", err)
	}
	second, err := d.parseTemplates()
	if err != nil {
		t.Fatalf("parseTemplates second: %v", err)
	}
	if first != second {
		t.Fatal("templates were re-parsed instead of cached")
	}

	client := &http.Client{Timeout: 5 * time.Second}
	base := dashboardBaseURL(d)
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, body := doRequest(t, client, http.MethodGet, base+"/?token="+url.QueryEscape(d.AuthToken()), "", "", "")
			if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Request Inspector") {
				errs <- fmt.Errorf("status=%d bodyLen=%d", resp.StatusCode, len(body))
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestDashboardHTMLAvoidsUnsafeInterpolation(t *testing.T) {
	content, err := ui.Templates.ReadFile("dashboard.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(content)
	if strings.Contains(html, "onclick=") {
		t.Fatal("dashboard.html must not contain inline onclick handlers")
	}
	if !strings.Contains(html, "data-log-id=") {
		t.Fatal("dashboard.html should use data-log-id delegation")
	}
	if !strings.Contains(html, "escapeHtml(") {
		t.Fatal("dashboard.html should escape dynamic values")
	}
	unsafe := []*regexp.Regexp{
		regexp.MustCompile(`\$\{log\.(method|path|id|client_ip|status_code)\}`),
		regexp.MustCompile(`\$\{selectedLog\.(method|path|client_ip|status_code)\}`),
		regexp.MustCompile(`\$\{k\}`),
		regexp.MustCompile(`\$\{\(v \|\| \[\]\)\.join`),
	}
	for _, re := range unsafe {
		if re.MatchString(html) {
			t.Fatalf("dashboard.html contains unescaped interpolation %s", re.String())
		}
	}
}

func TestDashboardRedactionAndMemoryBudget(t *testing.T) {
	t.Setenv(constants.DashboardCaptureBodiesEnv, "")
	d := New(0, "", nil, "")
	defer d.Stop()

	d.AddLog(types.HTTPLog{
		ID:     "log-1",
		Method: "POST",
		Path:   "/login",
		Request: types.RequestDetails{
			Headers: map[string][]string{
				"Authorization": {"Bearer secret-token"},
				"Cookie":        {"session=abc"},
				"Set-Cookie":    {"sid=xyz"},
				"X-API-Key":     {"key-123"},
				"Content-Type":  {"application/json"},
			},
			QueryParams: map[string][]string{
				"token":    {"query-secret"},
				"password": {"pw"},
				"page":     {"2"},
			},
			Body: `{"username":"alice","password":"super-secret","nested":{"token":"inner-token"},"items":[{"secret":"s1","ok":true}]}`,
		},
		Response: types.ResponseDetails{
			Headers: map[string][]string{
				"Set-Cookie":   {"session=resp-secret"},
				"Content-Type": {"application/json"},
			},
			Body: `{"access_token":"resp-token","status":"ok"}`,
		},
	})

	d.mu.RLock()
	entry := d.logs[0]
	d.mu.RUnlock()

	if got := entry.Request.Headers["Authorization"]; len(got) != 1 || got[0] != redactedValue {
		t.Fatalf("Authorization not redacted: %v", got)
	}
	if got := entry.Request.Headers["Cookie"]; len(got) != 1 || got[0] != redactedValue {
		t.Fatalf("Cookie not redacted: %v", got)
	}
	if got := entry.Request.Headers["Set-Cookie"]; len(got) != 1 || got[0] != redactedValue {
		t.Fatalf("request Set-Cookie not redacted: %v", got)
	}
	if got := entry.Request.Headers["X-API-Key"]; len(got) != 1 || got[0] != redactedValue {
		t.Fatalf("X-API-Key not redacted: %v", got)
	}
	if got := entry.Request.Headers["Content-Type"]; len(got) != 1 || got[0] != "application/json" {
		t.Fatalf("Content-Type should be preserved: %v", got)
	}
	if got := entry.Request.QueryParams["token"]; len(got) != 1 || got[0] != redactedValue {
		t.Fatalf("query token not redacted: %v", got)
	}
	if got := entry.Request.QueryParams["password"]; len(got) != 1 || got[0] != redactedValue {
		t.Fatalf("query password not redacted: %v", got)
	}
	if got := entry.Request.QueryParams["page"]; len(got) != 1 || got[0] != "2" {
		t.Fatalf("query page should be preserved: %v", got)
	}
	for _, secret := range []string{"super-secret", "inner-token", "s1", "resp-token", "resp-secret"} {
		if strings.Contains(entry.Request.Body, secret) || strings.Contains(entry.Response.Body, secret) ||
			strings.Contains(fmt.Sprint(entry.Response.Headers), secret) {
			t.Fatalf("sensitive value %q leaked", secret)
		}
	}
	if !strings.Contains(entry.Request.Body, "alice") || !strings.Contains(entry.Request.Body, `"ok":true`) {
		t.Fatalf("non-sensitive body data lost: %s", entry.Request.Body)
	}
	if !strings.Contains(entry.Response.Body, "ok") {
		t.Fatalf("non-sensitive response body lost: %s", entry.Response.Body)
	}
	if got := entry.Response.Headers["Set-Cookie"]; len(got) != 1 || got[0] != redactedValue {
		t.Fatalf("response Set-Cookie not redacted: %v", got)
	}

	d.AddLog(types.HTTPLog{
		ID: "log-form",
		Request: types.RequestDetails{
			Body: "username=bob&password=form-secret",
		},
	})
	d.mu.RLock()
	formEntry := d.logs[len(d.logs)-1]
	d.mu.RUnlock()
	if strings.Contains(formEntry.Request.Body, "form-secret") {
		t.Fatalf("form password leaked: %s", formEntry.Request.Body)
	}
	if !strings.Contains(formEntry.Request.Body, "username=bob") {
		t.Fatalf("form username lost: %s", formEntry.Request.Body)
	}

	bigBody := `{"password":"trunc-secret","data":"` + strings.Repeat("a", constants.DashboardMaxBodyBytes*2) + `"}`
	d.AddLog(types.HTTPLog{
		ID:       "log-big",
		Request:  types.RequestDetails{Body: bigBody},
		Response: types.ResponseDetails{Body: strings.Repeat("b", constants.DashboardMaxBodyBytes*3)},
	})
	d.mu.RLock()
	bigEntry := d.logs[len(d.logs)-1]
	d.mu.RUnlock()
	if len(bigEntry.Request.Body) > constants.DashboardMaxBodyBytes+len(truncationSuffix)+32 {
		t.Fatalf("request body not truncated: %d", len(bigEntry.Request.Body))
	}
	if len(bigEntry.Response.Body) > constants.DashboardMaxBodyBytes+len(truncationSuffix) {
		t.Fatalf("response body not truncated: %d", len(bigEntry.Response.Body))
	}
	if !strings.Contains(bigEntry.Request.Body, "[truncated]") {
		t.Fatalf("truncated body marker missing")
	}
	if strings.Contains(bigEntry.Request.Body, "trunc-secret") {
		t.Fatalf("truncated json password leaked: %s", bigEntry.Request.Body[:200])
	}

	budget := New(0, "", nil, "")
	defer budget.Stop()
	budget.maxLogs = 100
	budget.maxLogBytes = 2048
	for i := 0; i < 50; i++ {
		budget.AddLog(types.HTTPLog{
			ID: fmt.Sprintf("entry-%d", i),
			Request: types.RequestDetails{
				Body: strings.Repeat("x", 256),
			},
		})
	}
	budget.mu.RLock()
	retained := len(budget.logs)
	used := budget.logBytes
	lastID := budget.logs[len(budget.logs)-1].ID
	budget.mu.RUnlock()
	if used > budget.maxLogBytes {
		t.Fatalf("retained bytes %d exceed budget %d", used, budget.maxLogBytes)
	}
	if retained >= 50 {
		t.Fatalf("old logs were not evicted, retained=%d", retained)
	}
	if lastID != "entry-49" {
		t.Fatalf("newest log not retained, last=%s", lastID)
	}

	budget.maxLogs = 3
	for i := 0; i < 5; i++ {
		budget.AddLog(types.HTTPLog{ID: fmt.Sprintf("cap-%d", i)})
	}
	budget.mu.RLock()
	if len(budget.logs) != 3 {
		budget.mu.RUnlock()
		t.Fatalf("max logs not enforced: %d", len(budget.logs))
	}
	if budget.logs[2].ID != "cap-4" {
		budget.mu.RUnlock()
		t.Fatalf("unexpected retained order: %v", budget.logs[2].ID)
	}
	budget.mu.RUnlock()
}

func TestCaptureBodiesDisabled(t *testing.T) {
	for _, value := range []string{"0", "false", "FALSE", "no", "off", "disabled"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv(constants.DashboardCaptureBodiesEnv, value)
			if CaptureBodiesEnabled() {
				t.Fatalf("capture bodies should be disabled for %q", value)
			}
			d := New(0, "", nil, "")
			defer d.Stop()
			d.AddLog(types.HTTPLog{
				ID:         "disabled-body",
				Method:     "POST",
				Path:       "/api/disabled",
				StatusCode: 201,
				Request: types.RequestDetails{
					Headers: map[string][]string{
						"Authorization": {"Bearer secret"},
						"Content-Type":  {"application/json"},
					},
					QueryParams: map[string][]string{"token": {"query-secret"}},
					Body:        `{"password":"secret","user":"alice"}`,
				},
				Response: types.ResponseDetails{
					Headers: map[string][]string{
						"Set-Cookie":   {"session=secret"},
						"Content-Type": {"application/json"},
					},
					Body: `{"ok":true,"token":"secret"}`,
				},
			})
			d.mu.RLock()
			entry := d.logs[0]
			d.mu.RUnlock()
			if entry.Request.Body != "" || entry.Response.Body != "" {
				t.Fatalf("bodies should be dropped when capture disabled: req=%q resp=%q", entry.Request.Body, entry.Response.Body)
			}
			if entry.Method != "POST" || entry.Path != "/api/disabled" || entry.StatusCode != 201 {
				t.Fatalf("metadata lost: %+v", entry)
			}
			if got := entry.Request.Headers["Authorization"]; len(got) != 1 || got[0] != redactedValue {
				t.Fatalf("Authorization not redacted: %v", got)
			}
			if got := entry.Request.Headers["Content-Type"]; len(got) != 1 || got[0] != "application/json" {
				t.Fatalf("Content-Type lost: %v", got)
			}
			if got := entry.Request.QueryParams["token"]; len(got) != 1 || got[0] != redactedValue {
				t.Fatalf("query token not redacted: %v", got)
			}
			if got := entry.Response.Headers["Set-Cookie"]; len(got) != 1 || got[0] != redactedValue {
				t.Fatalf("Set-Cookie not redacted: %v", got)
			}
		})
	}
}

func TestCaptureBodiesEnabledByDefault(t *testing.T) {
	for _, value := range []string{"", "1", "true", "yes", "on"} {
		t.Setenv(constants.DashboardCaptureBodiesEnv, value)
		if !CaptureBodiesEnabled() {
			t.Fatalf("capture bodies should be enabled for %q", value)
		}
	}
	t.Setenv(constants.DashboardCaptureBodiesEnv, "")
	d := New(0, "", nil, "")
	defer d.Stop()
	d.AddLog(types.HTTPLog{
		ID: "enabled-body",
		Request: types.RequestDetails{
			Body: `{"password":"secret","user":"alice"}`,
		},
		Response: types.ResponseDetails{
			Body: `{"ok":true}`,
		},
	})
	d.mu.RLock()
	entry := d.logs[0]
	d.mu.RUnlock()
	if !strings.Contains(entry.Request.Body, "alice") || strings.Contains(entry.Request.Body, "secret") {
		t.Fatalf("enabled request body wrong: %s", entry.Request.Body)
	}
	if !strings.Contains(entry.Response.Body, "ok") {
		t.Fatalf("enabled response body wrong: %s", entry.Response.Body)
	}
}

func TestLargeBodyTruncationIsDeterministic(t *testing.T) {
	t.Setenv(constants.DashboardCaptureBodiesEnv, "1")
	d := New(0, "", nil, "")
	defer d.Stop()

	prefix := `{"password":"top-secret","data":"`
	largeRequest := prefix + strings.Repeat("a", constants.DashboardMaxBodyBytes*3) + `"}`
	largeResponse := strings.Repeat("b", constants.DashboardMaxBodyBytes*3)

	for i := 0; i < 2; i++ {
		d.AddLog(types.HTTPLog{
			ID:         fmt.Sprintf("large-%d", i),
			Method:     "POST",
			Path:       "/large",
			StatusCode: 200,
			Request: types.RequestDetails{
				Headers: map[string][]string{"Content-Type": {"application/json"}},
				Body:    largeRequest,
			},
			Response: types.ResponseDetails{
				Headers: map[string][]string{"Content-Type": {"text/plain"}},
				Body:    largeResponse,
			},
		})
	}

	d.mu.RLock()
	first := d.logs[0]
	second := d.logs[1]
	d.mu.RUnlock()

	if first.Request.Body != second.Request.Body {
		t.Fatal("truncation must be deterministic for identical bodies")
	}
	if len(first.Request.Body) > constants.DashboardMaxBodyBytes+len(truncationSuffix)+32 {
		t.Fatalf("request body not bounded: %d", len(first.Request.Body))
	}
	if !strings.HasSuffix(first.Request.Body, strings.TrimSpace(truncationSuffix)) {
		t.Fatalf("request body missing truncation marker")
	}
	if strings.Contains(first.Request.Body, "top-secret") {
		t.Fatalf("large truncated body leaked a sensitive field")
	}
	if len(first.Response.Body) != constants.DashboardMaxBodyBytes+len(truncationSuffix) {
		t.Fatalf("response body length = %d, want %d", len(first.Response.Body), constants.DashboardMaxBodyBytes+len(truncationSuffix))
	}
	if !strings.HasSuffix(first.Response.Body, "[truncated]") {
		t.Fatal("response body missing truncation marker")
	}
	if first.StatusCode != 200 || first.Method != "POST" || first.Path != "/large" {
		t.Fatalf("metadata lost for large body: %+v", first)
	}
}
