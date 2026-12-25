package ocppsecurity

import "errors"

var (
	// ErrProfileChange means that a station may not go from one security
	// profile to the other over OCPP (OCPP 1.6 Security Whitepaper,
	// A00.FR.005 and A05.FR.01).
	ErrProfileChange = errors.New(
		"ocppsecurity: security profile change not allowed",
	)

	// ErrInvalidKey means that a text is not a valid AuthorizationKey (OCPP
	// 1.6 Security Whitepaper, A00.FR.205). The error never holds the text.
	ErrInvalidKey = errors.New(
		"ocppsecurity: an AuthorizationKey is 32 to 40 hexadecimal digits, " +
			"16 to 20 bytes",
	)

	// ErrInvalidHash means that a text is not the text of a [KeyHash].
	ErrInvalidHash = errors.New("ocppsecurity: not a key hash")

	// ErrUnauthorized means that the Authorization header of a connection
	// request is missing or does not match the station (OCPP 1.6 Security
	// Whitepaper, A00.FR.207 and A00.FR.324). The answer to the request is
	// 401 Unauthorized.
	ErrUnauthorized = errors.New(
		"ocppsecurity: wrong or missing HTTP Basic credentials",
	)

	// ErrCertificate means that a server certificate breaks a rule of the
	// OCPP 1.6 Security Whitepaper, section 2.6.1, or cannot be read.
	ErrCertificate = errors.New("ocppsecurity: invalid server certificate")
)
