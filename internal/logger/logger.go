package logger

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"ssrok/internal/constants"
	"ssrok/internal/types"
)

type Logger struct {
	mu        sync.RWMutex
	file      *os.File
	enc       *json.Encoder
	logDir    string
	sessionID string
}

var (
	sensitiveQueryPattern  = regexp.MustCompile(`(?im)((?:^|[?&])(?:token|access[_-]?token|password|passwd|secret|api[_-]?key|key)=)[^&#\s"'<>]*`)
	sensitiveJSONPattern   = regexp.MustCompile(`(?i)("(?:token|access[_-]?token|password|passwd|secret|api[_-]?key|authorization|cookie)"\s*:\s*")[^"]*`)
	sensitiveHeaderPattern = regexp.MustCompile(`(?im)((?:authorization|proxy-authorization|cookie|set-cookie)\s*:\s*)[^\r\n]+`)
)

var sensitiveHeaders = map[string]struct{}{
	"authorization": {}, "proxy-authorization": {}, "cookie": {},
	"set-cookie": {}, "x-api-key": {}, "x-auth-token": {},
}

var sensitiveParams = map[string]struct{}{
	"token": {}, "access_token": {}, "password": {}, "passwd": {},
	"secret": {}, "key": {}, "api_key": {}, "apikey": {}, "auth": {},
}

// RedactSecrets masks tokens, query credentials, and sensitive headers in text.
func RedactSecrets(s string) string {
	if s == "" {
		return s
	}
	s = sensitiveQueryPattern.ReplaceAllString(s, "${1}[REDACTED]")
	s = sensitiveJSONPattern.ReplaceAllString(s, "${1}[REDACTED]")
	s = sensitiveHeaderPattern.ReplaceAllString(s, "${1}[REDACTED]")
	return s
}

func redactHeaderMap(headers map[string][]string) map[string][]string {
	if headers == nil {
		return nil
	}
	out := make(map[string][]string, len(headers))
	for key, values := range headers {
		if _, ok := sensitiveHeaders[strings.ToLower(key)]; ok {
			out[key] = []string{"[REDACTED]"}
			continue
		}
		redacted := make([]string, len(values))
		for i, v := range values {
			redacted[i] = RedactSecrets(v)
		}
		out[key] = redacted
	}
	return out
}

func redactQueryMap(params map[string][]string) map[string][]string {
	if params == nil {
		return nil
	}
	out := make(map[string][]string, len(params))
	for key, values := range params {
		if _, ok := sensitiveParams[strings.ToLower(key)]; ok {
			out[key] = []string{"[REDACTED]"}
			continue
		}
		redacted := make([]string, len(values))
		for i, v := range values {
			redacted[i] = RedactSecrets(v)
		}
		out[key] = redacted
	}
	return out
}

func sanitizeHTTPLog(entry *types.HTTPLog) {
	entry.Path = RedactSecrets(entry.Path)
	entry.UserAgent = RedactSecrets(entry.UserAgent)
	entry.Request.Headers = redactHeaderMap(entry.Request.Headers)
	entry.Request.QueryParams = redactQueryMap(entry.Request.QueryParams)
	entry.Request.Body = RedactSecrets(entry.Request.Body)
	entry.Response.Headers = redactHeaderMap(entry.Response.Headers)
	entry.Response.Body = RedactSecrets(entry.Response.Body)
}

func NewLogger(sessionID string) (*Logger, error) {
	logDir, err := getLogDir()
	if err != nil {
		return nil, fmt.Errorf("failed to get log directory: %w", err)
	}

	if err := os.MkdirAll(logDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create log directory: %w", err)
	}
	if err := os.Chmod(logDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to secure log directory: %w", err)
	}

	logFile := filepath.Join(logDir, fmt.Sprintf("%s.log", sessionID))

	file, err := os.OpenFile(logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, fmt.Errorf("failed to open log file: %w", err)
	}
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return nil, fmt.Errorf("failed to secure log file: %w", err)
	}

	return &Logger{
		file:      file,
		enc:       json.NewEncoder(file),
		logDir:    logDir,
		sessionID: sessionID,
	}, nil
}

func getLogDir() (string, error) {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}

	var logDir string
	switch runtime.GOOS {
	case "windows":
		logDir = filepath.Join(homeDir, "AppData", "Local", constants.AppName, "logs")
	case "darwin":
		logDir = filepath.Join(homeDir, "Library", "Logs", constants.AppName)
	default:
		logDir = filepath.Join(homeDir, ".local", "share", constants.AppName, "logs")
		if xdgData := os.Getenv("XDG_DATA_HOME"); xdgData != "" {
			logDir = filepath.Join(xdgData, constants.AppName, "logs")
		}
	}

	return logDir, nil
}

func (l *Logger) Log(entry types.HTTPLog) {
	l.mu.Lock()
	defer l.mu.Unlock()

	entry.Timestamp = time.Now()
	sanitizeHTTPLog(&entry)
	l.enc.Encode(entry)
}

func (l *Logger) LogData(direction string, data []byte, remoteAddr string, localPort int) {
	l.Log(types.HTTPLog{
		Method:     direction,
		Path:       "data",
		StatusCode: len(data),
		Timestamp:  time.Now(),
	})
}

func (l *Logger) LogError(direction string, err error, remoteAddr string, localPort int) {
	l.Log(types.HTTPLog{
		Method:     direction,
		Path:       "error",
		StatusCode: 0,
		Timestamp:  time.Now(),
	})
}

func (l *Logger) LogEvent(message string, localPort int) {
	l.Log(types.HTTPLog{
		Method:    "event",
		Path:      message,
		Timestamp: time.Now(),
	})
}

func (l *Logger) LogHTTP(method, path string, statusCode int, duration time.Duration, userAgent string, localPort int) {
	l.Log(types.HTTPLog{
		Method:     method,
		Path:       path,
		StatusCode: statusCode,
		Duration:   duration,
		UserAgent:  userAgent,
		Timestamp:  time.Now(),
	})
}

func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.file != nil {
		return l.file.Close()
	}
	return nil
}

func (l *Logger) GetLogPath() string {
	if l.file != nil {
		return l.file.Name()
	}
	return ""
}

func (l *Logger) GetLogDir() string {
	return l.logDir
}

func (l *Logger) GetSessionID() string {
	return l.sessionID
}
