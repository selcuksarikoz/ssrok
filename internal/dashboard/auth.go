package dashboard

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"ssrok/internal/constants"

	"github.com/google/uuid"
)

func generateAuthToken() string {
	buf := make([]byte, constants.DashboardTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		seed := time.Now().String() + uuid.NewString()
		sum := sha256.Sum256([]byte(seed))
		return hex.EncodeToString(sum[:])
	}
	return hex.EncodeToString(buf)
}

func (d *Dashboard) validToken(token string) bool {
	if token == "" || d.token == "" {
		return false
	}
	got := sha256.Sum256([]byte(token))
	want := sha256.Sum256([]byte(d.token))
	return subtle.ConstantTimeCompare(got[:], want[:]) == 1
}

func (d *Dashboard) authenticate(r *http.Request) (string, bool) {
	if values, ok := r.URL.Query()["token"]; ok {
		if len(values) != 1 || !d.validToken(values[0]) {
			return "", false
		}
		return "query", true
	}
	if values := r.Header.Values(constants.DashboardAuthHeader); len(values) > 0 {
		if len(values) != 1 || !d.validToken(values[0]) {
			return "", false
		}
		return "header", true
	}
	if cookie, err := r.Cookie(constants.DashboardAuthCookieName); err == nil {
		return "cookie", d.validToken(cookie.Value)
	}
	return "", false
}

func (d *Dashboard) setAuthCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     constants.DashboardAuthCookieName,
		Value:    d.token,
		Path:     "/",
		MaxAge:   int(constants.SessionDuration.Seconds()),
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteStrictMode,
	})
}

func (d *Dashboard) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := d.authenticate(r); !ok {
			writeUnauthorized(w)
			return
		}
		next(w, r)
	}
}

func writeUnauthorized(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
}

func (d *Dashboard) requireLocalRequest(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !d.validHost(r.Host) || !d.validOrigin(r) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (d *Dashboard) validHost(hostport string) bool {
	host := hostport
	port := ""
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		host, port = h, p
	} else if strings.Contains(hostport, ":") {
		return false
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host != "localhost" && host != "127.0.0.1" {
		return false
	}
	if port == "" {
		return d.port == 80
	}
	p, err := strconv.Atoi(port)
	return err == nil && p == d.port
}

func (d *Dashboard) validOrigin(r *http.Request) bool {
	values := r.Header.Values("Origin")
	if len(values) == 0 {
		return true
	}
	if len(values) != 1 {
		return false
	}
	raw := values[0]
	if raw == "" || raw == "null" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if !isLocalHostname(u.Hostname()) {
		return false
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	p, err := strconv.Atoi(port)
	return err == nil && p == d.port
}

func isLocalHostname(host string) bool {
	host = strings.ToLower(host)
	return host == "localhost" || host == "127.0.0.1"
}

func (d *Dashboard) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", d.contentSecurityPolicy())
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

func (d *Dashboard) contentSecurityPolicy() string {
	return fmt.Sprintf(
		"default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.tailwindcss.com; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self' ws://localhost:%d ws://127.0.0.1:%d; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
		d.port, d.port,
	)
}
