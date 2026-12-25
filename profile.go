package ocppsecurity

import "fmt"

// Profile is a security profile: how a station and the CSMS authenticate
// each other and protect the connection (OCPP 1.6 Security Whitepaper,
// section 2.1, Table 2). The number is the value of the configuration key
// SecurityProfile (section 7.6).
//
// A station and the CSMS "SHALL only use one security profile at a time"
// (A00.FR.001), and the CSMS rejects a connection with another profile than
// the one it uses for the station (A00.FR.002).
type Profile int

const (
	// ProfileNone is no security profile: "Default, when no security profile
	// is yet configured: 0" (section 7.6).
	ProfileNone Profile = 0
	// ProfileBasic is "Unsecured Transport with Basic Authentication". It
	// "SHOULD only be used in trusted networks" (A00.FR.201).
	ProfileBasic Profile = 1
	// ProfileTLSBasic is "TLS with Basic Authentication".
	ProfileTLSBasic Profile = 2
	// ProfileTLSClientCertificate is "TLS with Client Side Certificates".
	ProfileTLSClientCertificate Profile = 3
)

// IsValid reports whether p is one of the profiles 0 to 3.
func (p Profile) IsValid() bool {
	return p >= ProfileNone && p <= ProfileTLSClientCertificate
}

// UsesTLS reports whether a connection with the profile runs over TLS.
func (p Profile) UsesTLS() bool {
	return p == ProfileTLSBasic || p == ProfileTLSClientCertificate
}

// UsesAuthorizationKey reports whether the station authenticates with HTTP
// Basic and its AuthorizationKey (A00.FR.202 and A00.FR.301).
func (p Profile) UsesAuthorizationKey() bool {
	return p == ProfileBasic || p == ProfileTLSBasic
}

// CheckChange returns nil if a station with profile p may change to next
// over OCPP, with the configuration key SecurityProfile. It returns an error
// that wraps [ErrProfileChange] if it may not.
//
// A station may go to a higher profile. It may go to a lower one only from 3
// to 2, and only if its configuration key AllowSecurityProfileDowngrade is
// true, which allowDowngrade says (A00.FR.005, A05.FR.01 and A05.FR.10).
//
//nolint:revive // The flag is a configuration key of the station.
func (p Profile) CheckChange(next Profile, allowDowngrade bool) error {
	isDowngrade := p == ProfileTLSClientCertificate && next == ProfileTLSBasic

	if next.IsValid() && (next > p || isDowngrade && allowDowngrade) {
		return nil
	}

	return fmt.Errorf("%w: from %d to %d", ErrProfileChange, p, next)
}
