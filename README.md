# ocppsecurity

[![CI](https://github.com/evcorehq/ocppsecurity/actions/workflows/ci.yml/badge.svg)](https://github.com/evcorehq/ocppsecurity/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/evcorehq/ocppsecurity.svg)](https://pkg.go.dev/github.com/evcorehq/ocppsecurity)
[![Go version](https://img.shields.io/github/go-mod/go-version/evcorehq/ocppsecurity?logo=go)](#requirements)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

`ocppsecurity` holds the rules of the OCPP security profiles that a CSMS
applies to the connection of a station: the profile, the HTTP Basic password,
TLS and the certificate of the station.

> **Status:** in development, before v1.0.0. The API can change in any
> version, so pin the one that you use.
> [CHANGELOG.md](CHANGELOG.md) lists each change.

## Overview

The OCPP 1.6 Security Whitepaper (Edition 4) names three security profiles.
`ocppsecurity` turns their rules into Go functions. It opens no connection,
reads no file and stores nothing. It imports only the standard library.

| Profile | Station authentication | CSMS authentication | Channel |
| --- | --- | --- | --- |
| 1. Unsecured Transport with Basic Authentication | HTTP Basic | None | Not encrypted |
| 2. TLS with Basic Authentication | HTTP Basic | Server certificate | TLS |
| 3. TLS with Client Side Certificates | Client certificate | Server certificate | TLS |

Profile 0 is the value of a station that uses none of them.

| It does | It never does, and where that lives |
| --- | --- |
| Tell whether a station may change its profile over OCPP | Store the profile of a station: the core, [evcorehq/ocpp](https://github.com/evcorehq/ocpp) |
| Make an AuthorizationKey, hash it, and check an Authorization header | Store the hash, or send the key to a station: the core |
| Build the TLS configuration of the CSMS: versions, cipher suites, rules of the server certificate | Listen for connections: [ocppgateway](https://github.com/evcorehq/ocppgateway) and [ocppws](https://github.com/evcorehq/ocppws) |
| Check that a client certificate belongs to a station, read the CAs that may sign it, and check it against their certificate revocation lists | Store the CAs or the serial numbers, sign a certificate, or download a revocation list |
| | Build the security messages, such as SecurityEventNotification: [ocpp16messages](https://github.com/evcorehq/ocpp16messages) |

`ocppsecurity` is one piece of the evcore OCPP engine. Every piece can be used
alone, by any project.

## Requirements

- Go 1.26 or later.

## Install

```sh
go get github.com/evcorehq/ocppsecurity
```

## Usage

Make a key for a station, store its hash, and check each connection request:

```go
key := ocppsecurity.NewAuthorizationKey()
hash, err := key.Hash()
// Store hash.String(). Send key.Hex() to the station.

err = hash.CheckBasic(request.Header.Get("Authorization"), "CS001")
if errors.Is(err, ocppsecurity.ErrUnauthorized) {
    // Answer 401 Unauthorized.
}
```

- The key is 16 to 20 bytes, and its text is hexadecimal (A00.FR.205). The
  station sends the bytes, not the text, as the password (OCPP-J 1.6, section
  6.2.2).
- A key prints as `[redacted]`, so it does not reach a log (A01.FR.09). Only
  `Hex` returns it.
- The hash is salted (A01.FR.08): PBKDF2 with SHA-256 and 100,000
  iterations.

Serve TLS for profiles 2 and 3:

```go
config, err := ocppsecurity.ServerConfig(certificatesPEM, keysPEM)
listener := tls.NewListener(tcp, config)
```

- The PEM texts can hold an RSA and an ECDSA certificate, each with its
  chain and its key. The spec requires cipher suites for both (A00.FR.317).
- A station that offers less than TLS 1.2, or no suite of the list, cannot
  connect (A00.FR.314 and A00.FR.321).
- The subject of each server certificate needs a commonName (A00.FR.510) and
  an organizationName (A00.FR.509). A domain validated certificate from a
  public CA, such as Let's Encrypt, has no organizationName, so
  `ServerConfig` refuses it.

Check the certificate of a station in profile 3:

```go
config.ClientCAs, err = ocppsecurity.StationAuthorities(authoritiesPEM)
config.ClientAuth = tls.VerifyClientCertIfGiven

subject := ocppsecurity.StationSubject{
    SerialNumber: "SN-0001", OrganizationName: "Example CPO",
}
err = subject.CheckCertificate(state.PeerCertificates[0])
if errors.Is(err, ocppsecurity.ErrStationCertificate) {
    // End the connection.
}
```

- `crypto/tls` checks the certification path and the dates during the
  handshake (A00.FR.403). A wrong one ends the connection (A00.FR.407).
- The commonName is the serial number of the station (A00.FR.405), and an
  organizationName is the CPO, or an organization that the CPO trusts
  (A00.FR.404). Both must match letter by letter.

| Name | What it is |
| --- | --- |
| `Profile` | A security profile, 0 to 3, with `CheckChange` for a change of profile over OCPP |
| `AuthorizationKey` | The password of a station: `NewAuthorizationKey`, `ParseAuthorizationKey`, `Hex` and `Hash` |
| `NewBasicAuthPassword` | A random password of 20 characters, for a station of any OCPP version |
| `HashBasicAuthPassword` | The hash of the password of an OCPP 2.0.1 station, a text of 16 to 64 characters |
| `KeyHash` | What the CSMS stores: `ParseKeyHash`, `String` and `CheckBasic` |
| `ServerConfig` | The `crypto/tls` configuration of the CSMS |
| `StationAuthorities` | The CAs that may sign the certificate of a station |
| `StationSubject` | The serial number and the organization of a station, with `CheckCertificate` for its certificate |

## Dependencies

The standard library comes first. This module uses only these outside
modules:

| Module | Why |
| --- | --- |
| None | `ocppsecurity` uses the standard library only. |

## Documentation

- [pkg.go.dev](https://pkg.go.dev/github.com/evcorehq/ocppsecurity): the API
  reference and the runnable examples.
- [docs/](docs/README.md): design notes and architecture decision records.
- [docs/testing.md](docs/testing.md): the testing policy: the test
  levels, what a change owes, and how to run each level.
- [AGENTS.md](AGENTS.md): the commands and rules for people and coding
  agents who change this repository.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). By opening a pull request you accept
the [Contributor License Agreement](CLA.md).

## License

[MIT](LICENSE), copyright Alexis Sánchez.
