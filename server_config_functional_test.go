//go:build !unit && !integration

package ocppsecurity_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/evcorehq/ocppsecurity"
)

const (
	// serverName is the FQDN of the CSMS in these tests.
	serverName = "csms.example.com"
	// rsaBits is the smallest RSA key that the spec allows, and weakBits one
	// that it does not allow.
	rsaBits  = 2048
	weakBits = 2047
	// certificateLife is the validity of a test certificate.
	certificateLife = time.Hour
	// errHandshake reports an error that a test did not expect.
	errHandshake = "unexpected error: %v"
	// owner is the organization of a test certificate.
	owner = "CPO"
	// serial is the serial number of a test certificate.
	serial = 7
	// firstCertificate is the index of the certificate of the CSMS itself.
	firstCertificate = 0
)

// certificateFile is a certificate and its key, in PEM.
type certificateFile struct {
	certificate, key []byte
}

// newCertificate returns a self-signed certificate for the key. It has the
// given dnsNames.
func newCertificate(
	t *testing.T,
	signer crypto.Signer,
	commonName, organization string,
	dnsNames ...string,
) certificateFile {
	t.Helper()

	//nolint:exhaustruct_v5 // The zero values suit a test certificate.
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject: pkix.Name{
			CommonName: commonName, Organization: []string{organization},
		},
		DNSNames:              dnsNames,
		NotBefore:             time.Now().Add(-certificateLife),
		NotAfter:              time.Now().Add(certificateLife),
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	raw, err := x509.CreateCertificate(
		rand.Reader, template, template, signer.Public(), signer,
	)
	if err != nil {
		t.Fatal(err)
	}

	key, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		t.Fatal(err)
	}

	return certificateFile{
		certificate: encodePEM("CERTIFICATE", raw),
		key:         encodePEM("PRIVATE KEY", key),
	}
}

// encodePEM returns raw as one PEM block.
func encodePEM(blockType string, raw []byte) []byte {
	return pem.EncodeToMemory(
		&pem.Block{Type: blockType, Headers: nil, Bytes: raw},
	)
}

// rsaKey returns an RSA key of the given size.
func rsaKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}

	return key
}

// ecdsaKey returns an ECDSA key on the curve P-256.
func ecdsaKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	return key
}

// bothCertificates returns one file with an RSA and an ECDSA certificate, in
// that order. Both have the given dnsNames.
func bothCertificates(t *testing.T, dnsNames ...string) certificateFile {
	t.Helper()

	rsaFile := newCertificate(
		t, rsaKey(t, rsaBits), serverName, owner, dnsNames...,
	)
	ecdsaFile := newCertificate(
		t, ecdsaKey(t), serverName, owner, dnsNames...,
	)

	return certificateFile{
		certificate: slices.Concat(rsaFile.certificate, ecdsaFile.certificate),
		// The order of the keys does not matter.
		key: slices.Concat(ecdsaFile.key, rsaFile.key),
	}
}

// serverConfig returns the TLS configuration for file, or fails the test.
func serverConfig(t *testing.T, file certificateFile) *tls.Config {
	t.Helper()

	config, err := ocppsecurity.ServerConfig(file.certificate, file.key)
	if err != nil {
		t.Fatalf(errHandshake, err)
	}

	return config
}

// connect returns the two ends of a TCP connection. Unlike net.Pipe it holds
// what one end writes, so an alert does not wait for the other end to read.
//
//nolint:revive // The first end is the station, the second the CSMS.
func connect(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()

	listener, err := new(net.ListenConfig).Listen(
		t.Context(), "tcp", "127.0.0.1:0",
	)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = listener.Close() }()

	stationSide, err := new(net.Dialer).DialContext(
		t.Context(), "tcp", listener.Addr().String(),
	)
	if err != nil {
		t.Fatal(err)
	}

	csmsSide, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}

	return stationSide, csmsSide
}

// handshake runs a TLS handshake between a station with the configuration
// client and a CSMS with the configuration server.
func handshake(
	t *testing.T,
	server, client *tls.Config,
) (tls.ConnectionState, error) {
	t.Helper()

	stationSide, csmsSide := connect(t)

	t.Cleanup(func() {
		_ = stationSide.Close()
		_ = csmsSide.Close()
	})

	csms := tls.Server(csmsSide, server)
	done := make(chan error)

	go func() {
		err := csms.HandshakeContext(t.Context())
		if err != nil {
			_ = csmsSide.Close()
		}

		done <- err
	}()

	station := tls.Client(stationSide, client)

	err := station.HandshakeContext(t.Context())
	if err != nil {
		_ = stationSide.Close()
	}

	return station.ConnectionState(), errors.Join(err, <-done)
}

// stationConfig returns the TLS configuration of a station that offers the
// versions up to version, and only the cipher suite.
func stationConfig(version, suite uint16) *tls.Config {
	//nolint:exhaustruct_v5 // The zero values suit a test station.
	return &tls.Config{
		MinVersion: tls.VersionTLS10,
		MaxVersion: version,
		//nolint:gosec // The certificates are self-signed.
		InsecureSkipVerify: true,
		ServerName:         serverName,
		CipherSuites:       []uint16{suite},
	}
}

// checkSuite fails the test unless a station that offers only suite connects
// with it.
func checkSuite(t *testing.T, server *tls.Config, suite uint16) {
	t.Helper()

	state, err := handshake(t, server, stationConfig(tls.VersionTLS12, suite))
	if err != nil {
		t.Fatalf(errHandshake, err)
	}

	if state.CipherSuite != suite {
		t.Fatalf("got %s", tls.CipherSuiteName(state.CipherSuite))
	}
}

func TestServerConfig_cipherSuitesOfTheSpec(t *testing.T) {
	t.Parallel()

	// A00.FR.511: a dnsName "SHOULD NOT be used", so the FQDN can be in the
	// commonName alone.
	rsaFirst := serverConfig(t, bothCertificates(t))
	file := bothCertificates(t)
	block, rest := pem.Decode(file.certificate)
	file.certificate = slices.Concat(rest, pem.EncodeToMemory(block))
	ecdsaFirst := serverConfig(t, file)

	for name, server := range map[string]*tls.Config{
		"RSA first":   rsaFirst,
		"ECDSA first": ecdsaFirst,
		"dnsName":     serverConfig(t, bothCertificates(t, serverName)),
	} {
		// The four cipher suites of A00.FR.317.
		for _, suite := range []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
		} {
			t.Run(name+"/"+tls.CipherSuiteName(suite), func(t *testing.T) {
				t.Parallel()

				checkSuite(t, server, suite)
			})
		}
	}
}

// A certificate with the server name as its dnsName wins over an earlier one
// without it.
func TestServerConfig_serverName(t *testing.T) {
	t.Parallel()

	other := newCertificate(t, ecdsaKey(t), "other.example.com", owner)
	named := newCertificate(t, ecdsaKey(t), serverName, owner, serverName)

	state, err := handshake(t, serverConfig(t, certificateFile{
		certificate: slices.Concat(other.certificate, named.certificate),
		key:         slices.Concat(other.key, named.key),
	}), stationConfig(
		tls.VersionTLS12, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	))
	if err != nil {
		t.Fatalf(errHandshake, err)
	}

	err = state.PeerCertificates[firstCertificate].VerifyHostname(serverName)
	if err != nil {
		t.Fatal(err)
	}
}

// A00.FR.312: TLS 1.2 or above. The server gets a cipher suite of TLS 1.1 here,
// so that only its lowest version can refuse the station.
func TestServerConfig_lowestVersion(t *testing.T) {
	t.Parallel()

	server := serverConfig(t, bothCertificates(t))
	server.CipherSuites = append(
		server.CipherSuites, tls.TLS_RSA_WITH_AES_128_CBC_SHA,
	)

	_, err := handshake(t, server, stationConfig(
		tls.VersionTLS11, tls.TLS_RSA_WITH_AES_128_CBC_SHA,
	))
	if err == nil {
		t.Fatal("the CSMS accepted TLS 1.1")
	}
}

func TestServerConfig_refuses(t *testing.T) {
	t.Parallel()

	server := serverConfig(t, bothCertificates(t))

	for name, client := range map[string]*tls.Config{
		// A00.FR.319: no cipher suite that is unsuitable for legacy use.
		"3DES": stationConfig(
			tls.VersionTLS12, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
		),
		"CBC": stationConfig(
			tls.VersionTLS12, tls.TLS_RSA_WITH_AES_128_CBC_SHA,
		),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := handshake(t, server, client)
			if err == nil {
				t.Fatal("the CSMS accepted the connection")
			}
		})
	}
}

func TestServerConfig_newestVersion(t *testing.T) {
	t.Parallel()

	server := serverConfig(t, bothCertificates(t))

	state, err := handshake(
		t, server, stationConfig(tls.VersionTLS13, tls.TLS_AES_128_GCM_SHA256),
	)
	if err != nil {
		t.Fatalf(errHandshake, err)
	}

	if state.Version != tls.VersionTLS13 {
		t.Fatalf("got %s", tls.VersionName(state.Version))
	}
}

func TestServerConfig_sendsTheChain(t *testing.T) {
	t.Parallel()

	leaf := newCertificate(t, ecdsaKey(t), serverName, owner)
	issuer := newCertificate(t, ecdsaKey(t), "CA", owner)
	leaf.certificate = slices.Concat(leaf.certificate, issuer.certificate)

	state, err := handshake(t, serverConfig(t, leaf), stationConfig(
		tls.VersionTLS12, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	))
	if err != nil {
		t.Fatalf(errHandshake, err)
	}

	const chainLength = 2
	if len(state.PeerCertificates) != chainLength {
		t.Fatalf("got %d certificates", len(state.PeerCertificates))
	}
}

// damage breaks the base64 text of the PEM block. Package pem leaves such a
// block out without an error.
func damage(text []byte) []byte {
	const first = 1

	return bytes.Replace(text, []byte("-----\nM"), []byte("-----\n?"), first)
}

func TestServerConfig_invalid(t *testing.T) {
	t.Parallel()

	valid := newCertificate(t, ecdsaKey(t), serverName, owner)
	other := newCertificate(t, ecdsaKey(t), serverName, owner)
	weak := newCertificate(t, rsaKey(t, weakBits), serverName, owner)
	noName := newCertificate(t, ecdsaKey(t), "", owner)

	for name, file := range map[string]certificateFile{
		"no certificate": {certificate: nil, key: valid.key},
		"no key":         {certificate: valid.certificate, key: nil},
		"key of another": {certificate: valid.certificate, key: other.key},
		"weak RSA key":   weak,
		"no commonName":  noName,
		"broken certificate": {
			encodePEM("CERTIFICATE", []byte("x")), valid.key,
		},
		"unreadable certificate block": {
			slices.Concat(valid.certificate, damage(other.certificate)),
			valid.key,
		},
		"unreadable key block": {
			slices.Concat(valid.certificate, other.certificate),
			slices.Concat(valid.key, damage(other.key)),
		},
		"broken key": {
			valid.certificate, encodePEM("PRIVATE KEY", []byte("x")),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := ocppsecurity.ServerConfig(file.certificate, file.key)
			if !errors.Is(err, ocppsecurity.ErrCertificate) {
				t.Fatalf("got %v, want ErrCertificate", err)
			}
		})
	}
}

// A domain validated certificate of a public CA has no organizationName.
func TestServerConfig_noOrganizationName(t *testing.T) {
	t.Parallel()

	file := newCertificate(t, ecdsaKey(t), serverName, "")

	_, err := ocppsecurity.ServerConfig(file.certificate, file.key)
	if err != nil {
		t.Fatalf("ServerConfig: %v", err)
	}
}

func TestServerConfig_keyFormats(t *testing.T) {
	t.Parallel()

	rsaSigner, ecdsaSigner := rsaKey(t, rsaBits), ecdsaKey(t)

	rawECDSA, err := x509.MarshalECPrivateKey(ecdsaSigner)
	if err != nil {
		t.Fatal(err)
	}

	rsaFile := newCertificate(t, rsaSigner, serverName, owner)
	rsaFile.key = encodePEM(
		"RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaSigner),
	)
	ecdsaFile := newCertificate(t, ecdsaSigner, serverName, owner)
	ecdsaFile.key = encodePEM("EC PRIVATE KEY", rawECDSA)

	for _, file := range []certificateFile{rsaFile, ecdsaFile} {
		_ = serverConfig(t, file)
	}
}
