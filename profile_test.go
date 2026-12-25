//go:build !functional && !integration

package ocppsecurity_test

import (
	"errors"
	"testing"

	"github.com/evcorehq/ocppsecurity"
)

// The four profiles, and one that the spec does not have.
const (
	none      = ocppsecurity.ProfileNone
	basicOnly = ocppsecurity.ProfileBasic
	tlsBasic  = ocppsecurity.ProfileTLSBasic
	tlsClient = ocppsecurity.ProfileTLSClientCertificate
	tooHigh   = tlsClient + 1
)

func TestProfile_measures(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		profile         ocppsecurity.Profile
		valid, tls, key bool
	}{
		{none, true, false, false},
		{basicOnly, true, false, true},
		{tlsBasic, true, true, true},
		{tlsClient, true, true, false},
		{tooHigh, false, false, false},
	} {
		if got := test.profile.IsValid(); got != test.valid {
			t.Errorf("%d: IsValid() = %t", test.profile, got)
		}

		if got := test.profile.UsesTLS(); got != test.tls {
			t.Errorf("%d: UsesTLS() = %t", test.profile, got)
		}

		if got := test.profile.UsesAuthorizationKey(); got != test.key {
			t.Errorf("%d: UsesAuthorizationKey() = %t", test.profile, got)
		}
	}
}

func TestProfile_CheckChange(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		from, next ocppsecurity.Profile
		downgrade  bool
		allowed    bool
	}{
		"0 to 1":                  {none, basicOnly, false, true},
		"0 to 3":                  {none, tlsClient, false, true},
		"1 to 2":                  {basicOnly, tlsBasic, false, true},
		"2 to 3":                  {tlsBasic, tlsClient, false, true},
		"2 to 2":                  {tlsBasic, tlsBasic, false, false},
		"2 to 1":                  {tlsBasic, basicOnly, true, false},
		"3 to 1":                  {tlsClient, basicOnly, true, false},
		"1 to 0":                  {basicOnly, none, true, false},
		"3 to 2":                  {tlsClient, tlsBasic, false, false},
		"3 to 2 with the key set": {tlsClient, tlsBasic, true, true},
		"to an unknown profile":   {tlsBasic, tooHigh, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := test.from.CheckChange(test.next, test.downgrade)

			refused := errors.Is(err, ocppsecurity.ErrProfileChange)
			if refused == test.allowed || (err == nil) != test.allowed {
				t.Fatalf("got %v, want allowed = %t", err, test.allowed)
			}
		})
	}
}
