//go:build !functional && !integration

package ocppsecurity_test

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"

	"github.com/evcorehq/ocppsecurity"
)

// A new password is a text for OCPP 2.0.1 and 2.1. Its bytes in hexadecimal
// digits are the AuthorizationKey of OCPP 1.6.
func ExampleNewBasicAuthPassword() {
	password := ocppsecurity.NewBasicAuthPassword()
	_, err := ocppsecurity.ParseAuthorizationKey(
		hex.EncodeToString([]byte(password)),
	)

	fmt.Println(len(password), err)
	// Output:
	// 20 <nil>
}

// An OCPP 2.0.1 station sends its BasicAuthPassword as text.
func ExampleHashBasicAuthPassword() {
	hash, err := ocppsecurity.HashBasicAuthPassword("DEADBEEFDEADBEEF")
	fmt.Println(err)

	const header = "Basic QUwxMDAwOkRFQURCRUVGREVBREJFRUY="

	fmt.Println(hash.CheckBasic(header, "AL1000"))
	// Output:
	// <nil>
	// <nil>
}

// A CSMS stores the hash of the key and checks the Authorization header of
// each connection request. The values are the example of OCPP-J 1.6, section
// 6.2.2.
func ExampleKeyHash_CheckBasic() {
	key, err := ocppsecurity.ParseAuthorizationKey(
		"0001020304050607FFFFFFFFFFFFFFFFFFFFFFFF",
	)
	if err != nil {
		fmt.Println(err)

		return
	}

	hash, err := key.Hash()
	if err != nil {
		fmt.Println(err)

		return
	}

	const header = "Basic QUwxMDAwOgABAgMEBQYH////////////////"

	fmt.Println(hash.CheckBasic(header, "AL1000"))
	fmt.Println(hash.CheckBasic(header, "AL1001"))
	// Output:
	// <nil>
	// ocppsecurity: wrong or missing HTTP Basic credentials
}

// A key does not show its value when a program prints it.
func ExampleAuthorizationKey() {
	key := ocppsecurity.NewAuthorizationKey()

	fmt.Println(key)
	fmt.Println(len(key.Hex()))
	// Output:
	// [redacted]
	// 40
}

// A station may go to a more secure profile, and not back.
func ExampleProfile_CheckChange() {
	const (
		current        = ocppsecurity.ProfileBasic
		next           = ocppsecurity.ProfileTLSBasic
		allowDowngrade = false
	)

	fmt.Println(current.CheckChange(next, allowDowngrade))
	fmt.Println(next.CheckChange(current, allowDowngrade))
	// Output:
	// <nil>
	// ocppsecurity: security profile change not allowed: from 2 to 1
}

// In security profile 3 the certificate of a connection must belong to the
// station that connects.
func ExampleStationSubject_CheckCertificate() {
	station := ocppsecurity.StationSubject{
		SerialNumber:     "SN-0001",
		OrganizationName: "Example CPO",
	}

	// The certificate of another station of the same CPO. A server takes it
	// from tls.ConnectionState.PeerCertificates.
	//
	//nolint:exhaustruct_v5 // The check reads only the subject here.
	certificate := &x509.Certificate{
		Subject: pkix.Name{
			CommonName: "SN-0002", Organization: []string{"Example CPO"},
		},
	}

	fmt.Println(station.CheckCertificate(certificate))
	// Output:
	// ocppsecurity: wrong or missing station certificate: the commonName is not the serial number of the station (A00.FR.405)
}

// A CA publishes a list with the certificates that it revoked. The CSMS
// refuses these certificates.
func ExampleRevocationLists_Check() {
	const (
		authorityPEM = `-----BEGIN CERTIFICATE-----
MIIBvTCCAWOgAwIBAgIUZNmPkmne+Kj6qKcQDRbD6NNdGikwCgYIKoZIzj0EAwIw
KzEUMBIGA1UECgwLRXhhbXBsZSBDUE8xEzARBgNVBAMMClN0YXRpb24gQ0EwIBcN
MjYxMjMxMTMyMTE5WhgPMjEyNjEyMDcxMzIxMTlaMCsxFDASBgNVBAoMC0V4YW1w
bGUgQ1BPMRMwEQYDVQQDDApTdGF0aW9uIENBMFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAEr0rTxYp2QM7dUW8cMQRRCJFuJqXayOfnGNSAW83ABXUAwEC0mziMEs2D
xtD9RUm3rvC59f6+S8apXPfhfOy5UaNjMGEwHQYDVR0OBBYEFJ2whK0WsaZ58XOZ
JpSeRo4a6tZuMB8GA1UdIwQYMBaAFJ2whK0WsaZ58XOZJpSeRo4a6tZuMA8GA1Ud
EwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIEuH
nveqnMjrTNKIrtPMplfGdjCtxcqBFGpVsb2Wo3u2AiEAnXjQJcxZnuGDYLkIHqqz
UDWnCauSKGIGsSglFH+EnuM=
-----END CERTIFICATE-----`
		stationPEM = `-----BEGIN CERTIFICATE-----
MIIBlTCCATqgAwIBAgIBBzAKBggqhkjOPQQDAjArMRQwEgYDVQQKDAtFeGFtcGxl
IENQTzETMBEGA1UEAwwKU3RhdGlvbiBDQTAgFw0yNjEyMzExMzIxMTlaGA8yMTI2
MTIwNzEzMjExOVowKDEUMBIGA1UECgwLRXhhbXBsZSBDUE8xEDAOBgNVBAMMB1NO
LTAwMDEwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATW1zUDjVpHdCYn8WAsghq1
/SQDv0VOddRY8HXJrKqN2KO80MYnR6d9ze8TBVywz8uqS5eGNgztz96qRh4tSVel
o1AwTjAdBgNVHQ4EFgQUQHKadhTnPTG1uD2CaxxprvYYFxgwHwYDVR0jBBgwFoAU
nbCErRaxpnnxc5kmlJ5Gjhrq1m4wDAYDVR0TAQH/BAIwADAKBggqhkjOPQQDAgNJ
ADBGAiEArM9ZF4daAV4H9EQbtbDrHt2Fg+KSCG8LBrGDO6EArWACIQDBwWmlG45n
f7vnUndwqcAIRYHviKgWrxlCYCjUq9OZ+g==
-----END CERTIFICATE-----`
		listPEM = `-----BEGIN X509 CRL-----
MIHbMIGCAgEBMAoGCCqGSM49BAMCMCsxFDASBgNVBAoMC0V4YW1wbGUgQ1BPMRMw
EQYDVQQDDApTdGF0aW9uIENBFw0yNjEyMzExMzIxMTlaGA8yMTI2MTIwNzEzMjEx
OVowFDASAgEHFw0yNjEyMzExMzIxMTlaoA4wDDAKBgNVHRQEAwIBATAKBggqhkjO
PQQDAgNIADBFAiEAlku47tr/I5H0SlBydJsz3I81kYPGn5j4Q3udBLnZLOYCIANe
OZTcyf6NZqweqbDn5tqJTO//ZlXbfn8bCf8DQwfQ
-----END X509 CRL-----`
	)

	lists, err := ocppsecurity.StationRevocations([]byte(listPEM))
	if err != nil {
		fmt.Println(err)

		return
	}

	// A server takes the path from tls.ConnectionState.VerifiedChains.
	var path []*x509.Certificate

	for _, text := range []string{stationPEM, authorityPEM} {
		block, _ := pem.Decode([]byte(text))

		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			fmt.Println(err)

			return
		}

		path = append(path, certificate)
	}

	fmt.Println(lists.Check([][]*x509.Certificate{path}))
	// Output:
	// ocppsecurity: wrong or missing station certificate: CN=Station CA,O=Example CPO revoked the certificate of CN=SN-0001,O=Example CPO (A00.FR.705)
}
