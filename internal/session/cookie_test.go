package session

import (
	"bytes"
	"strings"
	"testing"

	"ssrok/internal/constants"
)

func TestLoadCookieSigningKeyFromEnv(t *testing.T) {
	secret := strings.Repeat("s", constants.MinCookieSecretLength)
	t.Setenv(constants.EnvCookieSecret, secret)

	if got := loadCookieSigningKey(); !bytes.Equal(got, []byte(secret)) {
		t.Fatal("expected key from env")
	}
}

func TestLoadCookieSigningKeyShortSecretIsRandom(t *testing.T) {
	t.Setenv(constants.EnvCookieSecret, "short")

	first, second := loadCookieSigningKey(), loadCookieSigningKey()
	if len(first) != constants.MinCookieSecretLength || bytes.Equal(first, second) {
		t.Fatal("expected distinct random keys")
	}
	if bytes.Equal(first, []byte("short")) {
		t.Fatal("short secret must not be used")
	}
}

func TestCookieSignRoundTrip(t *testing.T) {
	signed := SignCookieValue("abc")
	if uuid, ok := VerifyCookieValue(signed); !ok || uuid != "abc" {
		t.Fatalf("round trip failed: %q %v", uuid, ok)
	}
	if _, ok := VerifyCookieValue("abc:deadbeef"); ok {
		t.Fatal("forged signature accepted")
	}
}
