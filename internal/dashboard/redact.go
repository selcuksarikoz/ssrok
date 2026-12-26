package dashboard

import (
	"encoding/json"
	"net/url"
	"os"
	"regexp"
	"strings"

	"ssrok/internal/constants"
	"ssrok/internal/types"
)

const redactedValue = "[REDACTED]"

const truncationSuffix = "\n...[truncated]"

var (
	jsonSensitivePattern = regexp.MustCompile(`(?i)("(?:password|passwd|pwd|token|access_token|refresh_token|id_token|secret|client_secret|api_key|apikey|authorization|cookie|session|session_id|private_key)"\s*:\s*)"(?:[^"\\]|\\.)*"`)
	formSensitivePattern = regexp.MustCompile(`(?i)\b(password|passwd|pwd|token|access_token|refresh_token|secret|client_secret|api_key|apikey|authorization|cookie|session|session_id)=([^&\s"']*)`)
)

// CaptureBodiesEnabled reports whether request/response bodies are captured.
// The env var is read on each call so tests and long-running processes can
// change it without global mutable state.
func CaptureBodiesEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(constants.DashboardCaptureBodiesEnv))) {
	case "0", "false", "no", "off", "disabled":
		return false
	default:
		return true
	}
}

func sanitizeLogEntry(entry types.HTTPLog) types.HTTPLog {
	entry.Request.Headers = redactValues(entry.Request.Headers)
	entry.Request.QueryParams = redactValues(entry.Request.QueryParams)
	entry.Response.Headers = redactValues(entry.Response.Headers)
	if CaptureBodiesEnabled() {
		entry.Request.Body = sanitizeBody(entry.Request.Body)
		entry.Response.Body = sanitizeBody(entry.Response.Body)
	} else {
		entry.Request.Body = ""
		entry.Response.Body = ""
	}
	return entry
}

func redactValues(values map[string][]string) map[string][]string {
	if values == nil {
		return nil
	}
	out := make(map[string][]string, len(values))
	for key, vals := range values {
		if isSensitiveKey(key) {
			out[key] = []string{redactedValue}
			continue
		}
		cp := make([]string, len(vals))
		copy(cp, vals)
		out[key] = cp
	}
	return out
}

func isSensitiveKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	if k == "" {
		return false
	}
	switch k {
	case "authorization", "proxy-authorization", "cookie", "set-cookie",
		"authentication", "password", "passwd", "pwd", "secret", "token",
		"session", "sessionid", "session_id", "api_key", "apikey",
		"x-api-key", "x-auth-token", "x-access-token", "x-csrf-token",
		"x-xsrf-token", "x-session-token", "x-dashboard-token",
		"www-authenticate", "proxy-authenticate", "credential", "credentials",
		"private_key", "client_secret", "access_token", "refresh_token", "id_token":
		return true
	}
	for _, part := range []string{
		"token", "password", "passwd", "secret", "authorization", "cookie",
		"api-key", "apikey", "api_key", "session", "credential",
	} {
		if strings.Contains(k, part) {
			return true
		}
	}
	return false
}

func sanitizeBody(body string) string {
	if body == "" {
		return ""
	}
	body = truncateBody(body, constants.DashboardMaxBodyBytes)
	return redactBody(body)
}

func truncateBody(body string, max int) string {
	if max <= 0 || len(body) <= max {
		return body
	}
	return body[:max] + truncationSuffix
}

func redactBody(body string) string {
	if body == "" {
		return ""
	}
	trimmed := strings.TrimSpace(body)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()
		var parsed interface{}
		if err := dec.Decode(&parsed); err == nil {
			if out, err := json.Marshal(redactJSONValue(parsed)); err == nil {
				return string(out)
			}
		}
	}
	if strings.Contains(body, "=") && !strings.ContainsAny(body, "\r\n") {
		if vals, err := url.ParseQuery(body); err == nil {
			changed := false
			for key := range vals {
				if isSensitiveKey(key) {
					vals.Set(key, redactedValue)
					changed = true
				}
			}
			if changed {
				return vals.Encode()
			}
		}
	}
	redacted := jsonSensitivePattern.ReplaceAllString(body, `${1}"`+redactedValue+`"`)
	return formSensitivePattern.ReplaceAllString(redacted, `${1}=`+redactedValue)
}

func redactJSONValue(value interface{}) interface{} {
	switch v := value.(type) {
	case map[string]interface{}:
		for key, child := range v {
			if isSensitiveKey(key) {
				v[key] = redactedValue
				continue
			}
			v[key] = redactJSONValue(child)
		}
		return v
	case []interface{}:
		for i, child := range v {
			v[i] = redactJSONValue(child)
		}
		return v
	default:
		return value
	}
}

func estimateLogBytes(entry types.HTTPLog) int {
	size := 256 + len(entry.ID) + len(entry.Method) + len(entry.Path) +
		len(entry.UserAgent) + len(entry.ClientIP) +
		len(entry.Request.Body) + len(entry.Response.Body)
	size += estimateValuesBytes(entry.Request.Headers)
	size += estimateValuesBytes(entry.Request.QueryParams)
	size += estimateValuesBytes(entry.Response.Headers)
	return size
}

func estimateValuesBytes(values map[string][]string) int {
	size := 0
	for key, vals := range values {
		size += len(key) + 16
		for _, val := range vals {
			size += len(val) + 16
		}
	}
	return size
}
