package client

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"ssrok/internal/constants"
	"ssrok/internal/utils"
)

const (
	maxWizardLineLength     = 1024
	maxWizardPasswordLength = 256
	maxWizardNumberLength   = 16
	maxWizardAttempts       = 5
)

var errWizardInputTooLong = errors.New("input too long")

func isEOFError(err error) bool {
	return errors.Is(err, io.EOF)
}

func readLimitedLine(r *bufio.Reader, maxLen int) (string, bool, error) {
	if r == nil {
		return "", false, io.EOF
	}
	if maxLen <= 0 {
		maxLen = maxWizardLineLength
	}

	var b strings.Builder
	count := 0
	truncated := false
	for {
		c, _, err := r.ReadRune()
		if err != nil {
			if errors.Is(err, io.EOF) && b.Len() > 0 {
				return strings.TrimRight(b.String(), "\r"), truncated, nil
			}
			return strings.TrimRight(b.String(), "\r"), truncated, err
		}
		if c == '\n' {
			break
		}
		if c == utf8.RuneError {
			continue
		}
		if count < maxLen {
			b.WriteRune(c)
			count++
		} else {
			truncated = true
		}
	}
	return strings.TrimRight(b.String(), "\r"), truncated, nil
}

func parseRateLimitValue(s string) (int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return constants.DefaultRateLimit, nil
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("invalid rate limit")
	}
	return v, nil
}

func parseDurationMinutes(s string) (time.Duration, bool, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return constants.SessionDuration, false, nil
	}
	mins, err := strconv.Atoi(s)
	if err != nil || mins <= 0 {
		return 0, false, fmt.Errorf("invalid duration")
	}
	d := utils.ParseDuration(mins)
	if d < constants.MinSessionDuration {
		return constants.MinSessionDuration, true, nil
	}
	if d > constants.MaxSessionDuration {
		return constants.MaxSessionDuration, true, nil
	}
	return d, false, nil
}

func readSecretLine(reader *bufio.Reader, prompt string, maxLen int) (string, bool, error) {
	fmt.Fprint(os.Stdout, prompt)
	secret := isTerminalFile(os.Stdin)
	var restore func()
	if secret {
		r, err := setEcho(os.Stdin, false)
		if err != nil {
			fmt.Fprintln(os.Stdout)
			return "", false, fmt.Errorf("unable to hide password input: %w", err)
		}
		restore = r
	}
	line, truncated, err := readLimitedLine(reader, maxLen)
	if restore != nil {
		restore()
	}
	if secret {
		fmt.Fprintln(os.Stdout)
	}
	if err != nil {
		return "", truncated, err
	}
	if truncated {
		return "", true, errWizardInputTooLong
	}
	return strings.TrimSpace(line), false, nil
}
