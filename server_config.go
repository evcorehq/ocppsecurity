package ocppsecurity

import (
	"cmp"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
)

// Smallest keys of a certificate (OCPP 1.6 Security Whitepaper, A00.FR.502
// and A00.FR.503).
const (
	minRSABits   = 2048
	minCurveBits = 224
)

const (
	// lastItem is the distance of the last item of a list from its length.
	lastItem = 1
	// firstItem is the index of the first item of a list.
	firstItem = 0
	// certificateBlock is the type of a PEM block with a certificate.
	certificateBlock = "CERTIFICATE"
	// keyBlockSuffix ends the type of a PEM block with a private key:
	// "PRIVATE KEY", "RSA PRIVATE KEY" or "EC PRIVATE KEY".
	keyBlockSuffix = "PRIVATE KEY"
	// newLine and blockStart find the start of a PEM block.
	newLine    = "\n"
	blockStart = newLine + "-----BEGIN "
)

// ServerConfig returns the TLS configuration of a CSMS for security profiles
// 2 and 3 (OCPP 1.6 Security Whitepaper, sections 2.4 and 2.5). certificates
// and keys are PEM texts, the format of A00.FR.507.
//
// The configuration allows TLS 1.2 and above (A00.FR.312) and, for TLS 1.2,
// these cipher suites:
//   - the four that A00.FR.317 requires: TLS_ECDHE_ECDSA and TLS_RSA, each
//     with AES_128_GCM_SHA256 and AES_256_GCM_SHA384
//   - TLS_ECDHE_RSA with the same two, which give an RSA certificate forward
//     secrecy
//
// It uses no other suite, because the older ones have weaknesses
// (A00.FR.319), and no TLS compression, which package crypto/tls does not
// have (A00.FR.320).
//
// certificates can hold more than one server certificate, each followed by
// the certificates of its issuers. keys holds the private key of each, in any
// order. The suites that A00.FR.317 requires need "2 different certificates
// to support both Digital Signature Algorithms (RSA and ECDSA)", so a CSMS
// that serves every station has one of each. ServerConfig accepts one alone.
//
// Each station gets a certificate for the cipher suites that it offers. A
// certificate whose dnsName is the server name that the station sends comes
// first. The FQDN can be in the commonName alone, because a dnsName "SHOULD NOT
// be used" (A00.FR.511).
//
// ServerConfig returns an error that wraps [ErrCertificate] if:
//   - a PEM block cannot be read, there is no key, or a key has no
//     certificate
//   - the key of a certificate is an RSA key under 2048 bits, a curve under 224
//     bits, or neither RSA nor ECDSA (A00.FR.501 to A00.FR.503)
//   - a server certificate has no commonName in its subject, which must be
//     the FQDN of the CSMS (A00.FR.510)
//   - a server certificate has no organizationName in its subject
//     (A00.FR.509). A domain validated certificate from a public CA has none,
//     so it cannot be used.
//
// It does not check the FQDN itself, nor the dates of the certificate.
//
// To change the certificates, call ServerConfig again. A new value in the
// Certificates field alone does not reach a station that sends a server name.
func ServerConfig(certificates, keys []byte) (*tls.Config, error) {
	chain, err := parseCertificates(certificates, ErrCertificate)
	if err != nil {
		return nil, err
	}

	err = checkKeys(chain)
	if err != nil {
		return nil, err
	}

	signers, err := parseKeys(keys)
	if err != nil {
		return nil, err
	}

	pairs, err := pair(chain, signers)
	if err != nil {
		return nil, err
	}

	//nolint:exhaustruct_v5 // The zero values are the safe defaults.
	return &tls.Config{
		Certificates:   pairs,
		GetCertificate: chooser(pairs),
		MinVersion:     tls.VersionTLS12,
		//nolint:gosec // A00.FR.317 requires the two TLS_RSA suites.
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
		},
	}, nil
}

// chooser returns a function that chooses the certificate for a station that
// sends a server name. Package crypto/tls compares that name with the dnsName
// of a certificate only. When none has a dnsName (A00.FR.511), it takes the
// first certificate, also for a station that offers no suite for its key.
func chooser(
	certificates []tls.Certificate,
) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		unnamed := *hello
		unnamed.ServerName = ""

		// The last one lets crypto/tls refuse the station with its own alert.
		return cmp.Or(
			supported(hello, certificates),
			supported(&unnamed, certificates),
			&certificates[firstItem],
		), nil
	}
}

// supported returns the first certificate that suits the station, or nil.
func supported(
	hello *tls.ClientHelloInfo,
	certificates []tls.Certificate,
) *tls.Certificate {
	for index := range certificates {
		if hello.SupportsCertificate(&certificates[index]) == nil {
			return &certificates[index]
		}
	}

	return nil
}

// parseCertificates returns the certificates in the PEM text. It returns an
// error that wraps kind if one cannot be read.
func parseCertificates(
	text []byte,
	kind error,
) ([]*x509.Certificate, error) {
	blocks, err := pemBlocks(text, kind)
	if err != nil {
		return nil, err
	}

	var result []*x509.Certificate

	for _, block := range blocks {
		if block.Type != certificateBlock {
			continue
		}

		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", kind, err)
		}

		result = append(result, certificate)
	}

	return result, nil
}

// parseKeys returns the private keys in the PEM text.
func parseKeys(text []byte) ([]crypto.Signer, error) {
	blocks, err := pemBlocks(text, ErrCertificate)
	if err != nil {
		return nil, err
	}

	var result []crypto.Signer

	for _, block := range blocks {
		if !strings.HasSuffix(block.Type, keyBlockSuffix) {
			continue
		}

		signer, isSigner := parseKey(block.Bytes).(crypto.Signer)
		if !isSigner {
			return nil, fmt.Errorf(
				"%w: a private key cannot be read", ErrCertificate,
			)
		}

		result = append(result, signer)
	}

	if result == nil {
		return nil, fmt.Errorf("%w: no private key", ErrCertificate)
	}

	return result, nil
}

// pemBlocks returns the blocks of the PEM text. pem.Decode leaves out a block
// that it cannot read, so pemBlocks counts them. It returns an error that wraps
// kind if one is missing.
func pemBlocks(text []byte, kind error) ([]*pem.Block, error) {
	var blocks []*pem.Block

	for block, rest := pem.Decode(text); block != nil; {
		blocks = append(blocks, block)
		block, rest = pem.Decode(rest)
	}

	// A block starts on its own line.
	started := strings.Count(newLine+string(text), blockStart)
	if started > len(blocks) {
		return nil, fmt.Errorf(
			"%w: %d of %d PEM blocks cannot be read",
			kind, started-len(blocks), started,
		)
	}

	return blocks, nil
}

// parseKey returns the private key in raw, which is in one of the three
// forms that tools write: PKCS #8, PKCS #1 and SEC 1. It returns nil if raw
// is none of them.
func parseKey(raw []byte) crypto.PrivateKey {
	pkcs8, err := x509.ParsePKCS8PrivateKey(raw)
	if err == nil {
		return pkcs8
	}

	pkcs1, err := x509.ParsePKCS1PrivateKey(raw)
	if err == nil {
		return pkcs1
	}

	sec1, err := x509.ParseECPrivateKey(raw)
	if err == nil {
		return sec1
	}

	return nil
}

// pair returns each server certificate with its key and the certificates
// that follow it. A server certificate is one that has a key in signers.
func pair(
	certificates []*x509.Certificate,
	signers []crypto.Signer,
) ([]tls.Certificate, error) {
	var result []tls.Certificate

	for _, certificate := range certificates {
		signer := signerOf(certificate, signers)

		switch {
		case signer != nil:
			err := checkServerCertificate(certificate)
			if err != nil {
				return nil, err
			}

			//nolint:exhaustruct_v5 // The other fields are optional.
			result = append(result, tls.Certificate{
				Certificate: [][]byte{certificate.Raw},
				PrivateKey:  signer,
				Leaf:        certificate,
			})
		case result != nil:
			last := &result[len(result)-lastItem]
			last.Certificate = append(last.Certificate, certificate.Raw)
		default:
			// A certificate before the first server certificate has no use.
		}
	}

	if len(result) < len(signers) {
		return nil, fmt.Errorf(
			"%w: a private key has no certificate", ErrCertificate,
		)
	}

	return result, nil
}

// signerOf returns the key in signers of the certificate, or nil.
func signerOf(
	certificate *x509.Certificate,
	signers []crypto.Signer,
) crypto.Signer {
	public, isComparable := certificate.PublicKey.(interface {
		Equal(other crypto.PublicKey) bool
	})
	if !isComparable {
		return nil
	}

	for _, signer := range signers {
		if public.Equal(signer.Public()) {
			return signer
		}
	}

	return nil
}

// checkServerCertificate checks the rules of the OCPP 1.6 Security
// Whitepaper, section 2.6.1, for a server certificate.
func checkServerCertificate(certificate *x509.Certificate) error {
	if certificate.Subject.CommonName == "" {
		return fmt.Errorf(
			"%w: no commonName in the subject (A00.FR.510)", ErrCertificate,
		)
	}

	if strings.Join(certificate.Subject.Organization, "") == "" {
		return fmt.Errorf(
			"%w: no organizationName in the subject (A00.FR.509)",
			ErrCertificate,
		)
	}

	return nil
}

// checkKeys checks the key of each certificate, also of the ones that follow a
// server certificate: "All certificates SHALL use a private key that provides
// security equivalent to a symmetric key of at least 112 bits" (A00.FR.501).
func checkKeys(certificates []*x509.Certificate) error {
	for _, certificate := range certificates {
		err := checkKey(certificate, ErrCertificate)
		if err != nil {
			return err
		}
	}

	return nil
}

// checkKey returns an error that wraps kind if the key of the certificate is
// weaker than section 2.6.1 allows.
func checkKey(certificate *x509.Certificate, kind error) error {
	switch certificate.PublicKey.(type) {
	case *rsa.PublicKey, *ecdsa.PublicKey:
		if !isWeak(certificate) {
			return nil
		}
	default:
		// Another algorithm is not one of the suites of A00.FR.317.
	}

	return weakKeyError(kind)
}

// isWeak reports whether the certificate has an RSA or ECDSA key that is too
// small (A00.FR.502 and A00.FR.503).
func isWeak(certificate *x509.Certificate) bool {
	switch key := certificate.PublicKey.(type) {
	case *rsa.PublicKey:
		return key.N.BitLen() < minRSABits
	case *ecdsa.PublicKey:
		return key.Curve.Params().BitSize < minCurveBits
	default:
		return false
	}
}

func weakKeyError(kind error) error {
	return fmt.Errorf(
		"%w: not an RSA key of 2048 bits or more, nor an ECDSA key of 224 "+
			"bits or more (A00.FR.502 and A00.FR.503)", kind,
	)
}
