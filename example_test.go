//go:build !functional && !integration

package ocppsecurity_test

import (
	"encoding/hex"
	"crypto/x509"
	"crypto/x509/pkix"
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
