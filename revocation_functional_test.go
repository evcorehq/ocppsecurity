//go:build !unit && !integration

package ocppsecurity_test

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/evcorehq/ocppsecurity"
)

// revocationType is the type of a PEM block with a revocation list.
const revocationType = "X509 CRL"

// authority is a CA that signs certificates and revocation lists.
type authority struct {
	certificate *x509.Certificate
	key         crypto.Signer
}

// issue returns the certificate that a signs for the commonName, and its key. A
// nil a makes the new CA sign its own.
func (a *authority) issue(
	t *testing.T, commonName string, number int64,
) authority {
	t.Helper()

	return a.issueKey(t, commonName, number, ecdsaKey(t))
}

// issueKey is issue with the key of the certificate.
func (a *authority) issueKey(
	t *testing.T, commonName string, number int64, key crypto.Signer,
) authority {
	t.Helper()

	//nolint:exhaustruct_v5 // The zero values suit a test certificate.
	template := &x509.Certificate{
		SerialNumber: big.NewInt(number),
		Subject: pkix.Name{
			CommonName: commonName, Organization: []string{owner},
		},
		NotBefore:             time.Now().Add(-certificateLife),
		NotAfter:              time.Now().Add(certificateLife),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	issuer := authority{certificate: template, key: key}
	if a != nil {
		issuer = *a
	}

	raw, err := x509.CreateCertificate(
		rand.Reader, template, issuer.certificate, key.Public(), issuer.key,
	)
	if err != nil {
		t.Fatal(err)
	}

	certificate, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}

	return authority{certificate: certificate, key: key}
}

// revoke returns the revocation list with the serial numbers, issued at
// thisUpdate and good for certificateLife.
func (a *authority) revoke(
	t *testing.T,
	thisUpdate time.Time,
	extensions []pkix.Extension,
	numbers ...int64,
) []byte {
	t.Helper()

	return a.numbered(
		t, thisUpdate.UnixNano(), thisUpdate, extensions, numbers...,
	)
}

// numbered is revoke with the CRL number.
func (a *authority) numbered(
	t *testing.T,
	number int64,
	thisUpdate time.Time,
	extensions []pkix.Extension,
	numbers ...int64,
) []byte {
	t.Helper()

	const none = 0

	entries := make([]x509.RevocationListEntry, none, len(numbers))
	for _, number := range numbers {
		//nolint:exhaustruct_v5 // The other fields are optional.
		entries = append(entries, x509.RevocationListEntry{
			SerialNumber: big.NewInt(number), RevocationTime: thisUpdate,
		})
	}

	//nolint:exhaustruct_v5 // The other fields are optional.
	raw, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(number),
		ThisUpdate:                thisUpdate,
		NextUpdate:                thisUpdate.Add(certificateLife),
		RevokedCertificateEntries: entries,
		ExtraExtensions:           extensions,
	}, a.certificate, a.key)
	if err != nil {
		t.Fatal(err)
	}

	return encodePEM(revocationType, raw)
}

// rootName is the name of the CA that the CSMS trusts.
const rootName = "Root CA"

// Serial numbers of the certificates in the tests.
const (
	rootNumber = iota + 1
	subNumber
	stationNumber
	otherNumber
)

// revocationCase is a set of lists for one certification path.
type revocationCase struct {
	lists  []byte
	chains [][]*x509.Certificate
	want   error
}

// revocationCases returns a path with an intermediate CA, and lists for it.
func revocationCases(t *testing.T) map[string]revocationCase {
	t.Helper()

	const subName = "Station CA"

	now := time.Now().Add(-time.Minute).Truncate(time.Second)
	expired := now.Add(-certificateLife - time.Minute)
	refused := ocppsecurity.ErrStationCertificate

	root := (*authority)(nil).issue(t, rootName, rootNumber)
	sub := root.issue(t, subName, subNumber)
	// It has the name of the Station CA, and another key.
	forger := (*authority)(nil).issue(t, subName, subNumber)
	station := sub.issue(t, stationSerial, stationNumber).certificate

	path := []*x509.Certificate{station, sub.certificate, root.certificate}
	short := []*x509.Certificate{station, sub.certificate}
	chains := [][]*x509.Certificate{path}
	good := root.revoke(t, now, nil, otherNumber)

	with := func(list []byte) []byte { return slices.Concat(good, list) }

	return map[string]revocationCase{
		"valid": {with(sub.revoke(t, now, nil, otherNumber)), chains, nil},
		"revoked": {
			with(sub.revoke(t, now, nil, stationNumber)), chains, refused,
		},
		"revoked in the newest list": {
			with(slices.Concat(sub.revoke(t, now, nil, stationNumber),
				sub.revoke(t, now.Add(-time.Minute), nil))),
			chains, refused,
		},
		"revoked in the list with the highest number": {
			with(slices.Concat(sub.revoke(t, now, nil),
				sub.revoke(t, now.Add(time.Nanosecond), nil, stationNumber))),
			chains, refused,
		},
		"revoked intermediate CA": {
			slices.Concat(
				root.revoke(t, now, nil, subNumber), sub.revoke(t, now, nil),
			),
			chains, refused,
		},
		"no list of the CA": {good, chains, refused},
		"list of another key": {
			with(forger.revoke(t, now, nil)), chains, refused,
		},
		"old list": {with(sub.revoke(t, expired, nil)), chains, refused},
		"list of the future": {
			with(sub.revoke(t, now.Add(time.Hour), nil)), chains, refused,
		},
		"no path": {good, nil, refused},
		// The CSMS trusts the Station CA itself too.
		"one valid path": {
			sub.revoke(t, now, nil), [][]*x509.Certificate{path, short}, nil,
		},
	}
}

// "The CSMS SHALL verify the validity of the certificate with the certificate
// authority server" (A00.FR.705).
func TestRevocationLists_Check(t *testing.T) {
	t.Parallel()

	for name, test := range revocationCases(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			checkRevocation(t, test)
		})
	}
}

func checkRevocation(t *testing.T, test revocationCase) {
	t.Helper()

	lists, err := ocppsecurity.StationRevocations(test.lists)
	if err != nil {
		t.Fatal(err)
	}

	err = lists.Check(test.chains)
	if !errors.Is(err, test.want) {
		t.Errorf("got %v, want %v", err, test.want)
	}
}

// Two lists of one CA can disagree about which one is newer, for example when
// its clock or its CRL number went back. Then each revocation counts.
func TestRevocationLists_Check_twoLists(t *testing.T) {
	t.Parallel()

	const low, high = 1, 2

	root := (*authority)(nil).issue(t, rootName, rootNumber)
	station := root.issue(t, stationSerial, stationNumber).certificate
	chains := [][]*x509.Certificate{{station, root.certificate}}
	refused := ocppsecurity.ErrStationCertificate
	now := time.Now().Add(-time.Minute).Truncate(time.Second)

	list := func(number int64, at time.Time, revoked ...int64) []byte {
		return root.numbered(t, number, at, nil, revoked...)
	}

	for name, test := range map[string]struct {
		one, other []byte
		want       error
	}{
		"same date and number": {
			list(low, now), list(low, now, stationNumber), refused,
		},
		"higher number, earlier date": {
			list(low, now), list(high, now.Add(-time.Second), stationNumber),
			refused,
		},
		"lower number, later date": {
			list(high, now.Add(-time.Second)), list(low, now, stationNumber),
			refused,
		},
		"newer list no longer revokes": {
			list(low, now.Add(-time.Second), stationNumber), list(high, now),
			nil,
		},
		"list of the future": {
			list(low, now), list(high, now.Add(time.Hour)), nil,
		},
		"revoked in a list of the future": {
			list(low, now), list(high, now.Add(time.Hour), stationNumber),
			refused,
		},
		"one of two lists expired": {
			list(low, now), list(high, now.Add(-certificateLife)), refused,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			checkRevocation(t, revocationCase{
				slices.Concat(test.one, test.other), chains, test.want,
			})
			checkRevocation(t, revocationCase{
				slices.Concat(test.other, test.one), chains, test.want,
			})
		})
	}
}

// "All certificates SHALL use a private key that provides security equivalent
// to a symmetric key of at least 112 bits" (A00.FR.501). An Ed25519 key does.
func TestRevocationLists_Check_intermediateKey(t *testing.T) {
	t.Parallel()

	const weakBits, strongBits = 1024, 2048

	weak, weakErr := rsa.GenerateKey(rand.Reader, weakBits)
	strong, strongErr := rsa.GenerateKey(rand.Reader, strongBits)
	_, edwards, edwardsErr := ed25519.GenerateKey(rand.Reader)

	err := errors.Join(weakErr, strongErr, edwardsErr)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().Add(-time.Minute).Truncate(time.Second)
	root := (*authority)(nil).issue(t, rootName, rootNumber)

	for name, test := range map[string]struct {
		key  crypto.Signer
		want error
	}{
		"RSA of 1024 bits": {weak, ocppsecurity.ErrStationCertificate},
		"RSA of 2048 bits": {strong, nil},
		"Ed25519":          {edwards, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			sub := root.issueKey(t, "Station CA", subNumber, test.key)
			station := sub.issue(t, stationSerial, stationNumber).certificate

			checkRevocation(t, revocationCase{
				slices.Concat(
					root.revoke(t, now, nil), sub.revoke(t, now, nil),
				),
				[][]*x509.Certificate{
					{station, sub.certificate, root.certificate},
				},
				test.want,
			})
		})
	}
}

func TestStationRevocations_invalid(t *testing.T) {
	t.Parallel()

	// The deltaCRLIndicator (RFC 5280, section 5.2.4), for CRL number 1.
	//
	//nolint:revive // The numbers are the identifier and the DER of the RFC.
	delta := []pkix.Extension{{
		Id:       asn1.ObjectIdentifier{2, 5, 29, 27},
		Critical: true,
		Value:    []byte{asn1.TagInteger, 1, 1},
	}}

	root := (*authority)(nil).issue(t, rootName, rootNumber)
	good := root.revoke(t, time.Now(), nil)

	for name, text := range map[string][]byte{
		"no text":          nil,
		"no PEM":           []byte("x"),
		"certificate":      encodePEM(certificateType, root.certificate.Raw),
		"broken":           encodePEM(revocationType, []byte("x")),
		"unreadable block": slices.Concat(good, damage(good)),
		"delta CRL":        root.revoke(t, time.Now(), delta),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := ocppsecurity.StationRevocations(text)
			if !errors.Is(err, ocppsecurity.ErrRevocationList) {
				t.Fatalf("got %v, want ErrRevocationList", err)
			}
		})
	}
}
