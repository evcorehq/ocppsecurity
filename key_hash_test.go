//go:build !functional && !integration

package ocppsecurity_test

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/evcorehq/ocppsecurity"
)

const (
	// colon separates the username from the password.
	colon = ":"
	// iterations is the part of a hash with the number of iterations.
	iterations = "$100000$"
	// checksumLength is the length of a checksum in base64.
	checksumLength = 43
	// cut is how many characters a test drops from a checksum.
	cut = 4
)

// hashOf returns the KeyHash of the key in text, or fails the test.
func hashOf(t *testing.T, text string) ocppsecurity.KeyHash {
	t.Helper()

	hash, err := parseKey(t, text).Hash()
	if err != nil {
		t.Fatalf(errUnexpected, err)
	}

	return hash
}

// basic returns the Authorization header for the text of the credentials.
func basic(credentials string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(credentials))
}

func TestKeyHash_CheckBasic_specExample(t *testing.T) {
	t.Parallel()

	hash := hashOf(t, specKey)

	for _, header := range []string{
		specHeader,
		strings.ReplaceAll(specHeader, "Basic", "basic"),
		strings.ReplaceAll(specHeader, "Basic ", "Basic  "),
	} {
		err := hash.CheckBasic(header, specIdentity)
		if err != nil {
			t.Errorf("%q: %v", header, err)
		}
	}
}

// The zero value is no key, so no hash of it lets a station in with an empty
// password.
func TestAuthorizationKey_Hash_zero(t *testing.T) {
	t.Parallel()

	hash, err := ocppsecurity.AuthorizationKey{}.Hash()
	if !errors.Is(err, ocppsecurity.ErrInvalidKey) {
		t.Errorf("got %v, want ErrInvalidKey", err)
	}

	err = hash.CheckBasic(basic(specIdentity+colon), specIdentity)
	if err == nil {
		t.Error("the empty password is accepted")
	}
}

func TestKeyHash_CheckBasic_refuses(t *testing.T) {
	t.Parallel()

	const key = "0123456789abcdef"

	hash := hashOf(t, "30313233343536373839616263646566")

	for name, header := range map[string]string{
		"no header":          "",
		"other scheme":       "Bearer " + key,
		"no credentials":     "Basic",
		"not base64":         "Basic ***",
		"no colon":           basic(specIdentity),
		"other user":         basic("AL1001:" + key),
		"other spelling":     basic("al1000:" + key),
		"other password":     basic(specIdentity + ":0123456789abcdeF"),
		"empty password":     basic(specIdentity + ":"),
		"password and more":  basic(specIdentity + colon + key + "0"),
		"hexadecimal digits": basic(specIdentity + colon + specKey),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := hash.CheckBasic(header, specIdentity)
			if !errors.Is(err, ocppsecurity.ErrUnauthorized) {
				t.Fatalf("got %v, want ErrUnauthorized", err)
			}
		})
	}
}

func TestKeyHash_CheckBasic_colons(t *testing.T) {
	t.Parallel()

	// A binary key can hold the byte of a colon, and an identity can too.
	hash := hashOf(t, strings.Repeat("3A", len(specKey)/hexDigitsPerByte))
	key := strings.Repeat(colon, len(specKey)/hexDigitsPerByte)

	for _, identity := range []string{specIdentity, "site:1", colon} {
		err := hash.CheckBasic(basic(identity+colon+key), identity)
		if err != nil {
			t.Errorf("%q: %v", identity, err)
		}
	}
}

func TestKeyHash_salted(t *testing.T) {
	t.Parallel()

	first, second := hashOf(t, specKey), hashOf(t, specKey)
	if first == second {
		t.Fatal("two hashes of one key are equal: there is no salt")
	}
}

func TestParseKeyHash(t *testing.T) {
	t.Parallel()

	hash := hashOf(t, specKey)

	again, err := ocppsecurity.ParseKeyHash(hash.String())
	if err != nil {
		t.Fatalf(errUnexpected, err)
	}

	err = again.CheckBasic(specHeader, specIdentity)
	if err != nil {
		t.Fatalf(errUnexpected, err)
	}
}

func TestParseKeyHash_invalid(t *testing.T) {
	t.Parallel()

	valid := hashOf(t, specKey).String()

	for name, text := range map[string]string{
		"empty":             "",
		"a key":             specKey,
		"other algorithm":   strings.ReplaceAll(valid, "sha256", "sha1"),
		"no iterations":     strings.ReplaceAll(valid, iterations, "$0$"),
		"iterations letter": strings.ReplaceAll(valid, iterations, "$x$"),
		"too many iterations": strings.ReplaceAll(
			valid, iterations, "$100000000$",
		),
		"bad salt": "pbkdf2-sha256" + iterations + "*$" +
			strings.Repeat("A", checksumLength),
		"short checksum": valid[:len(valid)-cut],
		"extra part":     valid + "$",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := ocppsecurity.ParseKeyHash(text)
			if !errors.Is(err, ocppsecurity.ErrInvalidHash) {
				t.Fatalf("got %v, want ErrInvalidHash", err)
			}
		})
	}
}

func TestKeyHash_zeroValue(t *testing.T) {
	t.Parallel()

	var hash ocppsecurity.KeyHash

	err := hash.CheckBasic(specHeader, specIdentity)
	if !errors.Is(err, ocppsecurity.ErrUnauthorized) {
		t.Fatalf("got %v, want ErrUnauthorized", err)
	}
}
