// Package ocppsecurity holds the rules of the OCPP security profiles that a
// CSMS applies to the connection of a station: which profile a station uses,
// the password of HTTP Basic authentication, TLS, and the certificate of the
// station.
//
// The source is the OCPP 1.6 Security Whitepaper ("Improved security for OCPP
// 1.6-J", Edition 4), and section 6.2.2 of OCPP-J 1.6. OCPP 2.0.1 has the same
// profiles (Part 2, use cases A00 to A05). The identifiers in
// these comments, such as A00.FR.317, are its requirements.
//
// The package opens no connection, reads no file and stores nothing. It
// imports only the standard library. It returns errors and leaves the
// decision to the caller.
//
// # Security profiles
//
// A [Profile] is a number from 0 to 3. The CSMS uses one profile for a
// station and rejects a connection with another (A00.FR.002).
// [Profile.CheckChange] tells whether a station may change its profile over
// OCPP: never to a less secure one, except from 3 to 2 when the station
// allows it (A00.FR.005).
//
// # The password
//
// In profiles 1 and 2 a station authenticates with HTTP Basic. The username
// is the station identity and the password is its AuthorizationKey, 16 to 20
// bytes. [NewAuthorizationKey] makes a random one. The CSMS sends
// [AuthorizationKey.Hex] to the station and stores the [KeyHash]:
//
//	key := ocppsecurity.NewAuthorizationKey()
//	hash, err := key.Hash()
//	// Store hash.String(). Send key.Hex() in ChangeConfiguration.req.
//
// For each connection request of the station the CSMS checks the
// Authorization header before it upgrades the connection:
//
//	err := hash.CheckBasic(request.Header.Get("Authorization"), identity)
//	// An error means: answer 401 Unauthorized.
//
// An OCPP 2.0.1 station has a BasicAuthPassword: a text of 16 to 64
// characters, which it sends as it is (OCPP 2.0.1 Part 2, A00.FR.205).
// [NewBasicAuthPassword] makes a random one, and [HashBasicAuthPassword]
// returns the KeyHash of one.
//
// An [AuthorizationKey] never prints its value, so it does not reach a log.
//
// # TLS
//
// [ServerConfig] returns the crypto/tls configuration for profiles 2 and 3:
// TLS 1.2 or above, the cipher suites that the spec requires, and server
// certificates that meet its rules. The spec requires suites for RSA and for
// ECDSA certificates, so one file can hold both.
//
// # Station certificates
//
// In profile 3 a station authenticates with its own certificate.
// [StationAuthorities] returns the CAs that may sign it, so that crypto/tls
// checks the certification path during the handshake:
//
//	config, err := ocppsecurity.ServerConfig(certificates, keys)
//	config.ClientCAs, err = ocppsecurity.StationAuthorities(authorities)
//	config.ClientAuth = tls.VerifyClientCertIfGiven
//
// Then the CSMS checks that the certificate belongs to the station that
// connects. A certificate of another station has a valid path too:
//
//	subject := ocppsecurity.StationSubject{
//		SerialNumber: "SN-0001", OrganizationName: "Example CPO",
//	}
//	err := subject.CheckCertificate(state.PeerCertificates[0])
//
// The CSMS must also verify that no CA revoked the certificate (A00.FR.705 of
// OCPP 2.0.1 and 2.1). [StationRevocations] reads the certificate revocation
// lists of the CAs, and [RevocationLists.Check] looks at them after each
// handshake. The package does not download the lists.
package ocppsecurity
