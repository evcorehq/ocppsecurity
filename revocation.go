package ocppsecurity

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"slices"
	"time"
)

// revocationBlock is the type of a PEM block with a certificate revocation
// list.
const revocationBlock = "X509 CRL"

// sameOrder is the result of Compare or Cmp for equal values.
const sameOrder = 0

// RevocationLists holds the certificate revocation lists (RFC 5280, section 5)
// of the CAs that sign the certificates of stations. Use [StationRevocations].
// The zero value holds no list, so its Check refuses every certificate.
type RevocationLists struct {
	lists []*x509.RevocationList
}

// StationRevocations returns the certificate revocation lists in the PEM text
// lists. Each CA in the certification path of a station needs one: the CA
// that signed the certificate of the station, and each intermediate CA between
// that one and a CA of [StationAuthorities].
//
// StationRevocations returns an error that wraps [ErrRevocationList] if the
// text has no list, or if one cannot be read, has no nextUpdate (RFC 5280,
// section 5.1.2.5) or has a critical extension. Such an extension limits the
// list to a part of the certificates, for example in a delta CRL: "If a CRL
// contains a critical extension that the application cannot process, then the
// application MUST NOT use that CRL to determine the status of certificates"
// (section 5.2).
func StationRevocations(lists []byte) (RevocationLists, error) {
	var result RevocationLists

	blocks, err := pemBlocks(lists, ErrRevocationList)
	if err != nil {
		return result, err
	}

	for _, block := range blocks {
		if block.Type != revocationBlock {
			continue
		}

		list, err := parseRevocationList(block.Bytes)
		if err != nil {
			return RevocationLists{}, err
		}

		result.lists = append(result.lists, list)
	}

	if result.lists == nil {
		return result, fmt.Errorf("%w: no list", ErrRevocationList)
	}

	return result, nil
}

func parseRevocationList(raw []byte) (*x509.RevocationList, error) {
	list, err := x509.ParseRevocationList(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRevocationList, err)
	}

	if list.NextUpdate.IsZero() || hasCritical(list) {
		return nil, fmt.Errorf(
			"%w: the list of %s has no nextUpdate, or a critical extension "+
				"(RFC 5280, sections 5.1.2.5 and 5.2)",
			ErrRevocationList, list.Issuer,
		)
	}

	return list, nil
}

// Check returns nil if one of the certification paths in chains holds no
// revoked certificate: "The CSMS SHALL verify the validity of the certificate
// with the certificate authority server" (OCPP 2.0.1 and 2.1, A00.FR.705;
// A00.FR.704 of the OCPP 1.6 Security Whitepaper). Each path starts with the
// certificate of the station and ends with a CA that the CSMS trusts, which
// Check does not look at. Package crypto/tls returns them after a handshake:
//
//	config.VerifyConnection = func(state tls.ConnectionState) error {
//		if len(state.PeerCertificates) == 0 {
//			return nil // The station has security profile 1 or 2.
//		}
//
//		return lists.Check(state.VerifiedChains)
//	}
//
// Otherwise it returns an error that wraps [ErrStationCertificate]. It does so
// too when the status of a certificate is unknown: r has no list that its CA
// signed, or the time for the next update of the newest one has passed. So get
// a new list from the CA in time. When r has more than one list of a CA, and no
// one of them is clearly the newest, a revocation in each of them counts.
//
// Check also refuses a certificate in the path with an RSA key below 2048 bits
// or an ECDSA key below 224 bits (A00.FR.501 to A00.FR.503).
func (r RevocationLists) Check(chains [][]*x509.Certificate) error {
	now := time.Now()
	refused := fmt.Errorf(
		"%w: no certification path (A00.FR.403)", ErrStationCertificate,
	)

	for _, chain := range chains {
		refused = r.checkPath(chain, now)
		if refused == nil {
			return nil
		}
	}

	return refused
}

// checkPath checks each certificate of the path but the last one, which is a CA
// that the CSMS trusts.
func (r RevocationLists) checkPath(
	path []*x509.Certificate,
	now time.Time,
) error {
	var certificate *x509.Certificate

	for _, issuer := range path {
		if certificate != nil {
			err := r.checkCertificate(certificate, issuer, now)
			if err != nil {
				return err
			}
		}

		certificate = issuer
	}

	return nil
}

// checkCertificate checks the key of the certificate, and the certificate
// against the latest lists of its issuer.
func (r RevocationLists) checkCertificate(
	certificate, issuer *x509.Certificate,
	now time.Time,
) error {
	if isWeak(certificate) {
		return weakKeyError(ErrStationCertificate)
	}

	isCurrent := false

	for _, list := range r.latest(issuer, now) {
		switch {
		case isRevoked(list, certificate.SerialNumber):
			return fmt.Errorf(
				"%w: %s revoked the certificate of %s (A00.FR.705)",
				ErrStationCertificate, issuer.Subject, certificate.Subject,
			)
		case now.After(list.NextUpdate):
			return noCurrentList(issuer)
		case !now.Before(list.ThisUpdate):
			isCurrent = true
		default:
			// A list of the future only adds its revocations.
		}
	}

	if !isCurrent {
		return noCurrentList(issuer)
	}

	return nil
}

func noCurrentList(issuer *x509.Certificate) error {
	return fmt.Errorf(
		"%w: no current revocation list of %s (A00.FR.705)",
		ErrStationCertificate, issuer.Subject,
	)
}

// latest returns the lists that issuer signed, without the ones that another
// of them supersedes. A list of the future supersedes none.
func (r RevocationLists) latest(
	issuer *x509.Certificate,
	now time.Time,
) []*x509.RevocationList {
	signed := r.signedBy(issuer)

	return slices.DeleteFunc(slices.Clone(signed),
		func(list *x509.RevocationList) bool {
			return slices.ContainsFunc(signed,
				func(other *x509.RevocationList) bool {
					return !now.Before(other.ThisUpdate) &&
						supersedes(other, list)
				},
			)
		},
	)
}

// signedBy returns the lists that issuer signed. CheckSignatureFrom also checks
// that issuer may sign one.
func (r RevocationLists) signedBy(
	issuer *x509.Certificate,
) []*x509.RevocationList {
	var signed []*x509.RevocationList

	for _, list := range r.lists {
		if bytes.Equal(list.RawIssuer, issuer.RawSubject) &&
			list.CheckSignatureFrom(issuer) == nil {
			signed = append(signed, list)
		}
	}

	return signed
}

// supersedes reports whether list is newer than other. The CRL number "allows
// users to easily determine when a particular CRL supersedes another CRL" (RFC
// 5280, section 5.2.3). When the number and the date disagree, for example
// after the clock of the CA went back, neither list supersedes the other.
func supersedes(list, other *x509.RevocationList) bool {
	date := list.ThisUpdate.Compare(other.ThisUpdate)
	number := sameOrder

	if list.Number != nil && other.Number != nil {
		number = list.Number.Cmp(other.Number)
	}

	return date >= sameOrder && number >= sameOrder && date+number > sameOrder
}

func isRevoked(list *x509.RevocationList, serialNumber *big.Int) bool {
	return slices.ContainsFunc(list.RevokedCertificateEntries,
		func(entry x509.RevocationListEntry) bool {
			return entry.SerialNumber.Cmp(serialNumber) == sameOrder
		},
	)
}

// hasCritical reports whether the list or one of its entries has a critical
// extension.
func hasCritical(list *x509.RevocationList) bool {
	isCritical := func(extension pkix.Extension) bool {
		return extension.Critical
	}

	return slices.ContainsFunc(list.Extensions, isCritical) ||
		slices.ContainsFunc(list.RevokedCertificateEntries,
			func(entry x509.RevocationListEntry) bool {
				return slices.ContainsFunc(entry.Extensions, isCritical)
			},
		)
}
