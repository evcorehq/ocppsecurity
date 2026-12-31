package ocppsecurity

import (
	"crypto/x509"
	"fmt"
	"slices"
)

// StationSubject is what the certificate of one station must hold in its
// subject field, in security profile 3 (OCPP 1.6 Security Whitepaper, section
// 2.5).
type StationSubject struct {
	// SerialNumber is the unique serial number of the station, which the
	// manufacturer gives it (A00.FR.429). It is the CN of the certificate.
	SerialNumber string
	// OrganizationName is the name of the CPO, or of an organization that
	// the CPO trusts. It is an O of the certificate.
	OrganizationName string
}

// CheckCertificate returns nil if certificate belongs to the station: its
// commonName is the serial number (A00.FR.405) and one of its
// organizationNames is the organization (A00.FR.404). It returns an error
// that wraps [ErrStationCertificate] if not, or if:
//   - certificate is nil, because the station sent none (A00.FR.401)
//   - a field of s is empty: nothing matches it
//   - the key of the certificate is an RSA key under 2048 bits, a curve under
//     224 bits, or neither RSA nor ECDSA (A00.FR.501 to A00.FR.503)
//
// The spec says that the subject field "contains" the two values.
// CheckCertificate takes this as the whole value, letter by letter: the
// certificate of station CS12 does not match the serial number CS1.
//
// It does not check the certification path nor the dates (A00.FR.403). TLS
// does that, with the pool of [StationAuthorities]. [RevocationLists.Check]
// tells whether a CA revoked the certificate.
func (s StationSubject) CheckCertificate(certificate *x509.Certificate) error {
	switch {
	case certificate == nil:
		return fmt.Errorf(
			"%w: the station sent none (A00.FR.401)", ErrStationCertificate,
		)
	case s.OrganizationName == "" || !slices.Contains(
		certificate.Subject.Organization, s.OrganizationName,
	):
		return fmt.Errorf(
			"%w: not the organizationName of the station (A00.FR.404)",
			ErrStationCertificate,
		)
	case s.SerialNumber == "" ||
		certificate.Subject.CommonName != s.SerialNumber:
		return fmt.Errorf(
			"%w: the commonName is not the serial number of the station "+
				"(A00.FR.405)", ErrStationCertificate,
		)
	default:
		return checkKey(certificate, ErrStationCertificate)
	}
}

// StationAuthorities returns the pool of the CAs that may sign the
// certificate of a station. certificates is a PEM text with one CA or more, so
// a CSMS can trust the CAs of the manufacturers next to its own.
//
// A CSMS that listens with [ServerConfig] sets the pool as ClientCAs. Package
// crypto/tls then checks the certification path and the dates of each station
// certificate (A00.FR.403), and ends the connection if they are wrong
// (A00.FR.407). With the ClientAuth tls.VerifyClientCertIfGiven, stations of
// profile 2 can use the same port.
//
// StationAuthorities returns an error that wraps [ErrAuthority] if the text
// has no certificate, if one cannot be read or is not the certificate of a CA,
// or if the key of one is too weak (A00.FR.501 to A00.FR.503).
func StationAuthorities(certificates []byte) (*x509.CertPool, error) {
	authorities, err := parseCertificates(certificates, ErrAuthority)
	if err != nil {
		return nil, err
	}

	if authorities == nil {
		return nil, fmt.Errorf("%w: no certificate", ErrAuthority)
	}

	pool := x509.NewCertPool()

	for _, authority := range authorities {
		if !authority.IsCA {
			return nil, fmt.Errorf(
				"%w: %s is not a CA", ErrAuthority, authority.Subject,
			)
		}

		err := checkKey(authority, ErrAuthority)
		if err != nil {
			return nil, err
		}

		pool.AddCert(authority)
	}

	return pool, nil
}
