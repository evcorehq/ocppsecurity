//go:build !unit && !integration

package ocppsecurity_test

import (
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/evcorehq/ocppsecurity"
)

const (
	// stationSerial is the serial number of the station in these tests.
	stationSerial = "SN-0001"
	// stationIndex is the index of the certificate of the station in a chain.
	stationIndex = 0
	// authorityName is the commonName of the station CA.
	authorityName = "Station CA"
	// oneConnection is the number of handshakes that a test expects to end
	// well.
	oneConnection = 1
)

// subject is the station in these tests.
func subject() ocppsecurity.StationSubject {
	return ocppsecurity.StationSubject{
		SerialNumber: stationSerial, OrganizationName: owner,
	}
}

// parse returns the certificate in file.
func parse(t *testing.T, file certificateFile) *x509.Certificate {
	t.Helper()

	block, _ := pem.Decode(file.certificate)

	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	return certificate
}

func TestStationSubject_CheckCertificate(t *testing.T) {
	t.Parallel()

	const other = "Other"

	valid := parse(t, newCertificate(t, ecdsaKey(t), stationSerial, owner))
	twoOwners := parse(t, newCertificate(t, ecdsaKey(t), stationSerial, other))
	twoOwners.Subject.Organization = []string{other, owner}
	nameless := parse(t, newCertificate(t, ecdsaKey(t), "", ""))

	for name, test := range map[string]struct {
		subject     ocppsecurity.StationSubject
		certificate *x509.Certificate
		want        error
	}{
		"valid":          {subject(), valid, nil},
		"two owners":     {subject(), twoOwners, nil},
		"no certificate": {subject(), nil, ocppsecurity.ErrStationCertificate},
		"other owner": {
			subject(),
			parse(t, newCertificate(t, ecdsaKey(t), stationSerial, other)),
			ocppsecurity.ErrStationCertificate,
		},
		"serial number of another station": {
			subject(),
			parse(t, newCertificate(t, ecdsaKey(t), stationSerial+"2", owner)),
			ocppsecurity.ErrStationCertificate,
		},
		"weak key": {
			subject(),
			parse(t, newCertificate(
				t, rsaKey(t, weakBits), stationSerial, owner,
			)),
			ocppsecurity.ErrStationCertificate,
		},
		"station without data": {
			ocppsecurity.StationSubject{SerialNumber: "", OrganizationName: ""},
			nameless, ocppsecurity.ErrStationCertificate,
		},
		"station without serial number": {
			ocppsecurity.StationSubject{
				SerialNumber: "", OrganizationName: owner,
			},
			parse(t, newCertificate(t, ecdsaKey(t), "", owner)),
			ocppsecurity.ErrStationCertificate,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := test.subject.CheckCertificate(test.certificate)
			if !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
		})
	}
}

// signStation returns the certificate of a station that authority signs with
// key, valid until notAfter.
func signStation(
	t *testing.T,
	authority *x509.Certificate,
	key crypto.Signer,
	notAfter time.Time,
) tls.Certificate {
	t.Helper()

	stationKey := ecdsaKey(t)

	//nolint:exhaustruct_v5 // The zero values suit a test certificate.
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject: pkix.Name{
			CommonName: stationSerial, Organization: []string{owner},
		},
		NotBefore: notAfter.Add(-certificateLife),
		NotAfter:  notAfter,
	}

	raw, err := x509.CreateCertificate(
		rand.Reader, template, authority, stationKey.Public(), key,
	)
	if err != nil {
		t.Fatal(err)
	}

	//nolint:exhaustruct_v5 // The other fields are optional.
	return tls.Certificate{
		Certificate: [][]byte{raw}, PrivateKey: stationKey,
	}
}

// The CAs of the pool sign a station certificate that connects. A
// certificate of another CA, or one that has expired, ends the handshake
// (A00.FR.403 and A00.FR.407).
func TestStationAuthorities_handshake(t *testing.T) {
	t.Parallel()

	key, otherKey := ecdsaKey(t), ecdsaKey(t)
	file := newCertificate(t, key, authorityName, owner)
	authority := parse(t, file)
	later := time.Now().Add(certificateLife)

	pool, err := ocppsecurity.StationAuthorities(file.certificate)
	if err != nil {
		t.Fatal(err)
	}

	server := serverConfig(t, bothCertificates(t))
	server.ClientCAs = pool
	server.ClientAuth = tls.VerifyClientCertIfGiven

	seen := make(chan *x509.Certificate, oneConnection)
	server.VerifyConnection = func(state tls.ConnectionState) error {
		seen <- state.PeerCertificates[stationIndex]

		return nil
	}

	dial := func(certificate tls.Certificate) error {
		station := stationConfig(
			tls.VersionTLS12, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		)
		// Unlike Certificates, this sends a certificate that no CA of the
		// server signed.
		station.GetClientCertificate = func(
			*tls.CertificateRequestInfo,
		) (*tls.Certificate, error) {
			return &certificate, nil
		}

		_, err := handshake(t, server, station)

		return err
	}

	err = dial(signStation(t, authority, key, later))
	if err != nil {
		t.Fatalf(errHandshake, err)
	}

	err = subject().CheckCertificate(<-seen)
	if err != nil {
		t.Errorf("CheckCertificate: %v", err)
	}

	other := parse(t, newCertificate(t, otherKey, "Other CA", owner))
	if dial(signStation(t, other, otherKey, later)) == nil {
		t.Error("the CSMS accepted a certificate of another CA")
	}

	if dial(signStation(t, authority, key, time.Now().Add(
		-time.Minute,
	))) == nil {
		t.Error("the CSMS accepted an expired certificate")
	}
}

// certificateType is the type of a PEM block with a certificate.
const certificateType = "CERTIFICATE"

func TestStationAuthorities_invalid(t *testing.T) {
	t.Parallel()

	key := ecdsaKey(t)
	authority := parse(t, newCertificate(t, key, authorityName, owner))
	good := encodePEM(certificateType, authority.Raw)
	station := signStation(
		t, authority, key, time.Now().Add(certificateLife),
	)

	for name, text := range map[string][]byte{
		"empty":            nil,
		"no PEM":           []byte("x"),
		"broken":           encodePEM(certificateType, []byte("x")),
		"unreadable block": slices.Concat(good, damage(good)),
		"no CA":            encodePEM(
			certificateType, station.Certificate[stationIndex],
		),
		"weak key": newCertificate(
			t, rsaKey(t, weakBits), authorityName, owner,
		).certificate,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := ocppsecurity.StationAuthorities(text)
			if !errors.Is(err, ocppsecurity.ErrAuthority) {
				t.Fatalf("got %v, want ErrAuthority", err)
			}
		})
	}
}
