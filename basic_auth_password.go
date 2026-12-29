package ocppsecurity

import (
	"crypto/rand"
	"strings"
)

// Limits of a BasicAuthPassword: "minimum 16 and a maximum as defined by the
// maxLimit of configuration variable BasicAuthPassword, which must be at least
// 40 characters and at most 64" (OCPP 2.0.1 Part 2, A00.FR.205).
const (
	minPasswordLength = 16
	maxPasswordLength = 64
)

// passwordCharacters are the characters of a passwordString (OCPP 2.0.1 Part
// 2, primitive datatypes).
const passwordCharacters = "abcdefghijklmnopqrstuvwxyz" +
	"ABCDEFGHIJKLMNOPQRSTUVWXYZ" + "0123456789" + "*-_=:+|@."

// madeLength is the length of a new password: the most bytes that an
// AuthorizationKey of OCPP 1.6 can have.
const madeLength = maxKeyLength

// NewBasicAuthPassword returns a random password for a station: a
// passwordString of 20 characters, with 100 random bits. "Passwords SHOULD be
// generated randomly to ensure that the passwords have sufficient entropy"
// (OCPP 2.0.1 Part 2, A01.FR.07).
//
// A station of any OCPP version can use it. Its bytes in hexadecimal digits are
// an [AuthorizationKey] of OCPP 1.6, so a CSMS can make a password before it
// knows the version of the station.
func NewBasicAuthPassword() string {
	return rand.Text()[:madeLength]
}

// HashBasicAuthPassword returns the salted hash of the password of an OCPP
// 2.0.1 station, to store (A01.FR.08). The password is the value of the
// configuration variable BasicAuthPassword: a passwordString of 16 to 64
// characters. It returns [ErrInvalidPassword] for any other text.
//
// The station sends the characters of the password as they are. In OCPP 1.6
// it sends the bytes that the hexadecimal digits of an [AuthorizationKey]
// stand for. [KeyHash.CheckBasic] checks both.
//
// A station can have a lower limit than 64. The CSMS reads it in the maxLimit
// of BasicAuthPassword.
func HashBasicAuthPassword(password string) (KeyHash, error) {
	// Every character of the set is one byte long.
	if len(password) < minPasswordLength ||
		len(password) > maxPasswordLength ||
		strings.ContainsFunc(password, notInPassword) {
		return KeyHash{}, ErrInvalidPassword
	}

	return newHash(password)
}

func notInPassword(char rune) bool {
	return !strings.ContainsRune(passwordCharacters, char)
}
