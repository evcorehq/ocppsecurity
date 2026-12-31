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

	// ErrInvalidPassword means that a text is not a valid BasicAuthPassword
	// (OCPP 2.0.1 Part 2, A00.FR.205). The error never holds the text.
	ErrInvalidPassword = errors.New(
		"ocppsecurity: a BasicAuthPassword has 16 to 64 characters, each a " +
			"letter, a digit or one of \"*-_=:+|@.\"",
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

	// ErrAuthority means that a text holds no usable certificate of a CA for
	// the certificates of stations.
	ErrAuthority = errors.New("ocppsecurity: invalid station CA")

	// ErrRevocationList means that a text holds no usable certificate
	// revocation list for the certificates of stations.
	ErrRevocationList = errors.New("ocppsecurity: invalid revocation list")

	// ErrStationCertificate means that the certificate of a connection does
	// not belong to the station, or that its CA revoked it (OCPP 1.6 Security
	// Whitepaper, A00.FR.404, A00.FR.405, A00.FR.407 and A00.FR.704). The CSMS
	// ends the connection.
	ErrStationCertificate = errors.New(
		"ocppsecurity: wrong or missing station certificate",
	)
)
