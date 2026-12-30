package ocppsecurity

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
)

const (
	// hashAlgorithm names the hash in the text of a KeyHash.
	hashAlgorithm = "pbkdf2-sha256"
	// hashIterations is the work of a new hash.
	hashIterations = 100_000
	// maxIterations bounds the work that a stored hash can ask for.
	maxIterations = 10_000_000
	// noIterations is the number of iterations of the zero KeyHash.
	noIterations = 0
	// equal is what subtle.ConstantTimeCompare returns for equal values.
	equal = 1
	// saltLength is the length of the salt in bytes.
	saltLength = 16
	// hashSeparator separates the parts of the text of a KeyHash.
	hashSeparator = "$"
	// basicScheme is the scheme of HTTP Basic authentication (RFC 7617).
	basicScheme = "Basic"
	// credentialSeparator separates the username from the password.
	credentialSeparator = ":"
)

// KeyHash is the salted hash of the password of a station: an
// [AuthorizationKey] in OCPP 1.6, and a BasicAuthPassword in OCPP 2.0.1 (see
// [HashBasicAuthPassword]). "The Central System SHOULD only store salted
// password hashes, not the passwords themselves" (OCPP 1.6 Security
// Whitepaper, A01.FR.08).
//
// It is PBKDF2 with HMAC-SHA-256, 100,000 iterations and a random salt of 16
// bytes. The text of the hash holds the number of iterations, so a later
// version can raise it and still read the hashes that a CSMS has stored.
//
// The zero value matches no key.
type KeyHash struct {
	salt       string
	sum        string
	iterations int
}

// Hash returns the salted hash of the key, to store. Two hashes of one key
// differ, because each has its own salt. It returns [ErrInvalidKey] for the
// zero value, which is no key.
func (k AuthorizationKey) Hash() (KeyHash, error) {
	if k.value == nil {
		return KeyHash{}, ErrInvalidKey
	}

	return newHash(k.text())
}

// newHash returns the hash of password with a new salt.
func newHash(password string) (KeyHash, error) {
	salt := string(randomBytes(saltLength))

	sum, err := derive(password, salt, hashIterations)
	if err != nil {
		return KeyHash{}, err
	}

	return KeyHash{salt: salt, sum: sum, iterations: hashIterations}, nil
}

// ParseKeyHash returns the hash in text, a text that [KeyHash.String]
// returned. It returns [ErrInvalidHash] for any other text.
func ParseKeyHash(text string) (KeyHash, error) {
	rest, found := strings.CutPrefix(text, hashAlgorithm+hashSeparator)
	count, rest, hasSalt := strings.Cut(rest, hashSeparator)
	saltText, sumText, hasSum := strings.Cut(rest, hashSeparator)

	if !found || !hasSalt || !hasSum {
		return KeyHash{}, ErrInvalidHash
	}

	iterations, countErr := strconv.Atoi(count)
	salt, saltErr := base64.RawStdEncoding.DecodeString(saltText)
	sum, sumErr := base64.RawStdEncoding.DecodeString(sumText)

	switch {
	case countErr != nil, saltErr != nil, sumErr != nil,
		iterations <= noIterations, iterations > maxIterations,
		len(salt) != saltLength, len(sum) != sha256.Size:
		return KeyHash{}, ErrInvalidHash
	default:
		return KeyHash{
			salt: string(salt), sum: string(sum), iterations: iterations,
		}, nil
	}
}

// String returns the hash as a text to store:
// "pbkdf2-sha256$iterations$salt$hash", with the last two parts in base64.
func (h KeyHash) String() string {
	return strings.Join([]string{
		hashAlgorithm,
		strconv.Itoa(h.iterations),
		base64.RawStdEncoding.EncodeToString([]byte(h.salt)),
		base64.RawStdEncoding.EncodeToString([]byte(h.sum)),
	}, hashSeparator)
}

// CheckBasic returns nil if authorization, the Authorization header of a
// connection request, holds the HTTP Basic credentials of the station: the
// username is identity, the station identity in the URL of the request, and
// the password is the one that h is the hash of (A00.FR.204 and A00.FR.207,
// in OCPP 1.6 and 2.0.1). Otherwise it returns [ErrUnauthorized].
//
// The username must have the same spelling as identity, because a station
// uses one identity for both. The password is the bytes of the key in OCPP
// 1.6, and the text of the password in OCPP 2.0.1. The check takes the same
// time for every wrong password of up to 64 bytes. A longer one is no password
// of a station, and the check refuses it at once.
func (h KeyHash) CheckBasic(authorization, identity string) error {
	scheme, encoded, _ := strings.Cut(authorization, " ")

	credentials, err := base64.StdEncoding.DecodeString(
		strings.TrimLeft(encoded, " "),
	)
	if err != nil || !strings.EqualFold(scheme, basicScheme) {
		return ErrUnauthorized
	}

	// The identity is known, so a colon in the identity or in the key does
	// not matter.
	password, isStation := strings.CutPrefix(
		string(credentials), identity+credentialSeparator,
	)
	if !isStation || !h.matches(password) {
		return ErrUnauthorized
	}

	return nil
}

// matches reports whether h is the hash of password.
func (h KeyHash) matches(password string) bool {
	// A longer password matches no key. The zero hash has no iterations.
	if len(password) > maxPasswordLength || h.iterations == noIterations {
		return false
	}

	sum, err := derive(password, h.salt, h.iterations)

	return err == nil &&
		subtle.ConstantTimeCompare([]byte(sum), []byte(h.sum)) == equal
}

// derive returns the PBKDF2 key of password.
func derive(password, salt string, iterations int) (string, error) {
	sum, err := pbkdf2.Key(
		sha256.New, password, []byte(salt), iterations, sha256.Size,
	)
	if err != nil {
		return "", fmt.Errorf("ocppsecurity: hash the key: %w", err)
	}

	return string(sum), nil
}
