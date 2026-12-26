package client

import (
	"bufio"
	"fmt"
	"os"
	"time"

	"ssrok/internal/constants"
	"ssrok/internal/types"
	"ssrok/internal/utils"
)

// RunConfigWizard executes the interactive setup for the tunnel client.
func RunConfigWizard(targetHost string, targetPort int, useTLS bool, isScreen bool) types.ConfigRequest {
	reader := bufio.NewReader(os.Stdin)
	color := colorEnabled()

	PrintStep(1, "Local server configuration")
	PrintHint("Target: " + sanitizeLine(targetHost, 80) + ":" + fmt.Sprintf("%d", targetPort))
	fmt.Printf("  %s ", style(color, constants.ColorBold, "Protocol:"))
	if useTLS {
		fmt.Println(style(color, constants.ColorGreen, "HTTPS (auto-detected)"))
	} else {
		fmt.Println("HTTP (auto-detected)")
	}

	password := promptWizardPassword(reader)

	fmt.Println()
	fmt.Println()

	PrintStep(3, "Rate limit (0 = unlimited)")
	rateLimit := promptWizardRateLimit(reader)
	fmt.Println()

	PrintStep(4, "Duration (5-1440 min)")
	expiresIn := promptWizardDuration(reader)
	fmt.Println()

	return types.ConfigRequest{
		Port:      targetPort,
		Password:  password,
		RateLimit: rateLimit,
		UseTLS:    useTLS,
		E2EE:      true,
		ExpiresIn: expiresIn,
	}
}

func promptWizardPassword(reader *bufio.Reader) string {
	PrintStep(2, "Password (optional)")
	PrintHint("Empty password still requires clicking 'Access' on login page")

	color := colorEnabled()
	prompt := fmt.Sprintf("  %s ", style(color, constants.ColorBold, "Password:"))
	for attempt := 0; attempt < maxWizardAttempts; attempt++ {
		value, _, err := readSecretLine(reader, prompt, maxWizardPasswordLength)
		if err == nil {
			return value
		}
		if isEOFError(err) {
			PrintHint("Input closed; using empty password")
			return ""
		}
		if err == errWizardInputTooLong {
			PrintHint(fmt.Sprintf("Password too long (max %d characters); try again", maxWizardPasswordLength))
			continue
		}
		PrintHint("Could not read password: " + err.Error())
		return ""
	}
	PrintHint("Too many invalid password attempts; using empty password")
	return ""
}

func promptWizardRateLimit(reader *bufio.Reader) int {
	color := colorEnabled()
	for attempt := 0; attempt < maxWizardAttempts; attempt++ {
		fmt.Printf("  %s [%d]: ", style(color, constants.ColorBold, "Req/min"), constants.DefaultRateLimit)
		line, truncated, err := readLimitedLine(reader, maxWizardNumberLength)
		if err != nil {
			if isEOFError(err) {
				PrintHint(fmt.Sprintf("Input closed; using default: %d req/min", constants.DefaultRateLimit))
				return constants.DefaultRateLimit
			}
			PrintHint("Failed to read input; using default: " + err.Error())
			return constants.DefaultRateLimit
		}
		if truncated {
			PrintHint("Input too long; enter a shorter number")
			continue
		}
		value, perr := parseRateLimitValue(line)
		if perr != nil {
			PrintHint("Invalid number; enter 0 or a positive integer")
			continue
		}
		if value == 0 {
			PrintHint("unlimited")
		} else {
			PrintHint(fmt.Sprintf("-> %d req/min per IP", value))
		}
		return value
	}
	PrintHint(fmt.Sprintf("Too many invalid attempts; using default: %d req/min", constants.DefaultRateLimit))
	return constants.DefaultRateLimit
}

func promptWizardDuration(reader *bufio.Reader) time.Duration {
	color := colorEnabled()
	for attempt := 0; attempt < maxWizardAttempts; attempt++ {
		fmt.Printf("  %s [60]: ", style(color, constants.ColorBold, "Minutes"))
		line, truncated, err := readLimitedLine(reader, maxWizardNumberLength)
		if err != nil {
			if isEOFError(err) {
				PrintHint(fmt.Sprintf("Input closed; using default: %s", utils.FormatDuration(constants.SessionDuration)))
				return constants.SessionDuration
			}
			PrintHint("Failed to read input; using default: " + err.Error())
			return constants.SessionDuration
		}
		if truncated {
			PrintHint("Input too long; enter a shorter number")
			continue
		}
		value, clamped, perr := parseDurationMinutes(line)
		if perr != nil {
			PrintHint("Invalid duration; enter a positive number of minutes")
			continue
		}
		if clamped {
			PrintHint(fmt.Sprintf("-> clamped to %s", value))
		} else {
			PrintHint(fmt.Sprintf("-> %d min", int(value.Minutes())))
		}
		return value
	}
	PrintHint(fmt.Sprintf("Too many invalid attempts; using default: %s", utils.FormatDuration(constants.SessionDuration)))
	return constants.SessionDuration
}
