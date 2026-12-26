package server

import (
	"net/http"
	"strings"

	"ssrok/internal/security"
	"ssrok/internal/utils"
)

// PublicHost returns the host clients reached the server on, falling back to the configured host and port.
func (s *Server) PublicHost(r *http.Request, scheme string) string {
	candidates := []string{r.Header.Get("X-Forwarded-Host"), r.Host}
	for _, candidate := range candidates {
		host := strings.TrimSpace(strings.Split(candidate, ",")[0])
		if host != "" && security.ValidateHost(host) {
			return host
		}
	}

	if utils.IsStandardPort(scheme, s.Port) {
		return s.Host
	}
	return s.Host + ":" + s.Port
}
