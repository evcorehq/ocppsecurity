//go:build !functional && !integration

package ocppsecurity_test

import (
	"fmt"

	"github.com/evcorehq/ocppsecurity"
)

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
