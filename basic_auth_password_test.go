//go:build !functional && !integration

package ocppsecurity_test

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/evcorehq/ocppsecurity"
)

// allowed has each kind of character that a passwordString can hold.
const allowed = "azAZ09*-_=:+|@."

// A new password works for OCPP 1.6 and for OCPP 2.x, and no two are the same.
func TestNewBasicAuthPassword(t *testing.T) {
	t.Parallel()

	password := ocppsecurity.NewBasicAuthPassword()
	if password == ocppsecurity.NewBasicAuthPassword() {
		t.Error("two passwords are the same")
	}

	_, err := ocppsecurity.HashBasicAuthPassword(password)
	if err != nil {
		t.Errorf("HashBasicAuthPassword: %v", err)
	}

	_, err = ocppsecurity.ParseAuthorizationKey(
		hex.EncodeToString([]byte(password)),
	)
	if err != nil {
		t.Errorf("ParseAuthorizationKey: %v", err)
	}
}

func TestHashBasicAuthPassword(t *testing.T) {
	t.Parallel()

	const longest = 64

	for _, password := range []string{
		"0" + allowed,
		strings.Repeat("a", longest),
		// The text of a key in hexadecimal is a password too.
		specKey,
	} {
		hash, err := ocppsecurity.HashBasicAuthPassword(password)
		if err != nil {
			t.Fatalf("%q: %v", password, err)
		}

		err = hash.CheckBasic(
			basic(specIdentity+colon+password), specIdentity,
		)
		if err != nil {
			t.Errorf("%q: %v", password, err)
		}
	}
}

func TestHashBasicAuthPassword_invalid(t *testing.T) {
	t.Parallel()

	const tooLong = 65

	for _, password := range []string{
		"",
		allowed,
		strings.Repeat("a", tooLong),
		allowed + " ",
		allowed + "/",
		allowed + "\u00e9",
	} {
		_, err := ocppsecurity.HashBasicAuthPassword(password)
		if !errors.Is(err, ocppsecurity.ErrInvalidPassword) {
			t.Errorf("%q: got %v, want ErrInvalidPassword", password, err)
		}
	}
}
