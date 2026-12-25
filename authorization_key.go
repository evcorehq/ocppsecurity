package ocppsecurity

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
)

// Limits of an AuthorizationKey: "Minimal 16-bytes long" and "20 bytes
// maximum" (OCPP 1.6 Security Whitepaper, A00.FR.205).
const (
	minKeyLength = 16
	maxKeyLength = 20
)

// redacted is what a secret prints.
const redacted = "[redacted]"

// AuthorizationKey is the password that a station sends with HTTP Basic
// authentication in security profiles 1 and 2. OCPP 1.6 stores it in the
// configuration key AuthorizationKey, in hexadecimal (OCPP-J 1.6, section
// 6.2.2; OCPP 1.6 Security Whitepaper, sections 2.3.1 and 7.2).
//
// The key is 16 to 20 bytes, and any byte can be in it. The station sends
// the bytes, not the hexadecimal digits: section 6.2.2 of OCPP-J 1.6 shows
// it with an example.
//
// An AuthorizationKey prints as "[redacted]" with every verb of package fmt,
// so that it does not reach a log by accident (A01.FR.09). Only
// [AuthorizationKey.Hex] returns it. Store its [KeyHash], not the key.
//
// The zero value is no key: its Hex is empty.
type AuthorizationKey struct {
	// value is a pointer because package fmt does not call Format on a
	// field with no exported name: it prints the address, not the key.
	value *string
}

// NewAuthorizationKey returns a random key of 20 bytes, the longest that the
// spec allows. "Passwords SHOULD be generated randomly to ensure that the
// passwords have sufficient entropy" (A01.FR.07), and different stations
// should have different ones (A01.FR.06).
func NewAuthorizationKey() AuthorizationKey {
	return newKey(randomBytes(maxKeyLength))
}

// ParseAuthorizationKey returns the key in text, the value of the
// configuration key AuthorizationKey: 32 to 40 hexadecimal digits, in upper
// or lower case. It returns [ErrInvalidKey] for any other text.
func ParseAuthorizationKey(text string) (AuthorizationKey, error) {
	value, err := hex.DecodeString(text)
	if err != nil || len(value) < minKeyLength || len(value) > maxKeyLength {
		return AuthorizationKey{}, ErrInvalidKey
	}

	return newKey(value), nil
}

// Hex returns the key as the value of the configuration key
// AuthorizationKey, for the ChangeConfiguration.req that sets it
// (A01.FR.02). The digits are in upper case, as in OCPP-J 1.6.
func (k AuthorizationKey) Hex() string {
	return strings.ToUpper(hex.EncodeToString([]byte(k.text())))
}

// Format writes "[redacted]" for every verb, so that no format string
// prints the key.
func (AuthorizationKey) Format(state fmt.State, _ rune) {
	// A Formatter has no way to report an error.
	_, _ = io.WriteString(state, redacted)
}

// newKey returns the key with the bytes in value.
func newKey(value []byte) AuthorizationKey {
	text := string(value)

	return AuthorizationKey{value: &text}
}

// text returns the bytes of the key as a string.
func (k AuthorizationKey) text() string {
	if k.value == nil {
		return ""
	}

	return *k.value
}

// randomBytes returns length random bytes. crypto/rand.Read never returns an
// error.
func randomBytes(length int) []byte {
	value := make([]byte, length)
	// Read never fails: it ends the program instead.
	_, _ = rand.Read(value)

	return value
}
