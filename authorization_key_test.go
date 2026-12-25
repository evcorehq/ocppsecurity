//go:build !functional && !integration

package ocppsecurity_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/evcorehq/ocppsecurity"
)

const (
	// specIdentity, specKey and specHeader are the example of OCPP-J 1.6,
	// section 6.2.2.
	specIdentity = "AL1000"
	specKey      = "0001020304050607FFFFFFFFFFFFFFFFFFFFFFFF"
	specHeader   = "Basic QUwxMDAwOgABAgMEBQYH////////////////"
	// hexDigitsPerByte is the length of a byte in hexadecimal.
	hexDigitsPerByte = 2
	// errUnexpected reports an error that a test did not expect.
	errUnexpected = "unexpected error: %v"
)

// parseKey returns the AuthorizationKey in text, or fails the test.
func parseKey(t *testing.T, text string) ocppsecurity.AuthorizationKey {
	t.Helper()

	key, err := ocppsecurity.ParseAuthorizationKey(text)
	if err != nil {
		t.Fatalf(errUnexpected, err)
	}

	return key
}

func TestParseAuthorizationKey(t *testing.T) {
	t.Parallel()

	if got := parseKey(t, strings.ToLower(specKey)).Hex(); got != specKey {
		t.Fatalf("got %s, want %s", got, specKey)
	}
}

func TestParseAuthorizationKey_length(t *testing.T) {
	t.Parallel()

	const (
		fifteen = "0102030405060708090A0B0C0D0E0F"
		sixteen = "00" + fifteen
	)

	for text, valid := range map[string]bool{
		"":                     false,
		fifteen:                false,
		sixteen:                true,
		sixteen + "10111213":   true,
		sixteen + "1011121314": false,
	} {
		_, err := ocppsecurity.ParseAuthorizationKey(text)
		if (err == nil) != valid {
			t.Errorf("%q: got %v, want valid = %t", text, err, valid)
		}
	}
}

func TestParseAuthorizationKey_errorHidesTheKey(t *testing.T) {
	t.Parallel()

	secret := strings.Repeat("zz", len(specKey)/hexDigitsPerByte)

	_, err := ocppsecurity.ParseAuthorizationKey(secret)
	if !errors.Is(err, ocppsecurity.ErrInvalidKey) {
		t.Fatalf("got %v, want ErrInvalidKey", err)
	}

	if strings.Contains(err.Error(), "zz") {
		t.Fatalf("the error shows the key: %v", err)
	}
}

func TestNewAuthorizationKey(t *testing.T) {
	t.Parallel()

	first := ocppsecurity.NewAuthorizationKey()
	second := ocppsecurity.NewAuthorizationKey()

	if first.Hex() == second.Hex() {
		t.Fatal("two new keys are equal")
	}

	if len(first.Hex()) != len(specKey) {
		t.Fatalf("got %d digits, want %d", len(first.Hex()), len(specKey))
	}
}

func TestAuthorizationKey_neverPrintsTheKey(t *testing.T) {
	t.Parallel()

	key := parseKey(t, specKey)

	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%x", "%d"} {
		if got := fmt.Sprintf(format, key); got != "[redacted]" {
			t.Errorf("%s prints %q", format, got)
		}
	}
}

func TestAuthorizationKey_neverPrintsAsHiddenField(t *testing.T) {
	t.Parallel()

	// Package fmt does not call Format on a field with no exported name.
	holder := struct{ key ocppsecurity.AuthorizationKey }{
		key: parseKey(t, "30313233343536373839616263646566"),
	}

	if got := fmt.Sprintf("%+v %q", holder, holder); strings.Contains(
		got, "0123456789",
	) {
		t.Fatalf("a hidden field prints the key: %s", got)
	}
}
