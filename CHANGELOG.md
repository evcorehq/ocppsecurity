# Changelog

All notable changes to this project are listed in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
with the section names of Conventional Changelog. The project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Bug Fixes

- `RevocationLists.Check` counts the revocations of every list of a CA that no
  other list clearly supersedes, by its date and its CRL number (RFC 5280,
  section 5.2.3). Before, a revoked certificate passed when two lists had the
  same date and number, or when they disagreed about which one is newer.
  ([#29](https://github.com/evcorehq/ocppsecurity/pull/29))
- `RevocationLists.Check` uses the current list of a CA when there is also one
  of the future. Before, it refused every station of that CA.
  ([#29](https://github.com/evcorehq/ocppsecurity/pull/29))
- `RevocationLists.Check` refuses a path with an intermediate CA whose RSA or
  ECDSA key is too small (A00.FR.501 to A00.FR.503).
  ([#29](https://github.com/evcorehq/ocppsecurity/pull/29))

### Documentation

- The testing guide names PostgreSQL 16, the oldest version that EVCore supports,
  in place of 19.

## [v0.3.0] - 2026-12-31

### Features

- `StationRevocations` reads the certificate revocation lists of the station
  CAs, and `RevocationLists.Check` refuses a station certificate that its CA
  revoked, or whose status no current list tells ("The CSMS SHALL verify the
  validity of the certificate with the certificate authority server",
  A00.FR.705).

### Bug Fixes

- `ServerConfig` refuses a certificate chain with an intermediate certificate
  whose key is too weak (A00.FR.501 and A00.FR.502).
- `ServerConfig` and `StationAuthorities` return an error when a PEM block of
  the text cannot be read. They left such a block out, so a CSMS could run
  without its ECDSA certificate (A00.FR.317) or without one of its CAs.
- `AuthorizationKey.Hash` returns `ErrInvalidKey` for the zero value. Before,
  its hash accepted the empty password.
- **BREAKING:** `ServerConfig` refuses a server certificate without an
  organizationName, which A00.FR.509 requires. A domain validated certificate
  from a public CA, such as Let's Encrypt, has none, so a CSMS needs a
  certificate with one.

### Build System

- Each pull request runs the strictness suite of `ocpp-conformance`: rules of the
  OCPP spec against the real engine, built with the change. `AGENTS.md` says what
  to do when a rule fails.
- CI keeps the Go modules and the compiled code between runs, and skips its jobs
  on `main` when a pull request passed with the same files.
- `govulncheck` runs in the Test job of a pull request. The Security workflow
  runs every Sunday only.

## [v0.2.1] - 2026-12-30

### Bug Fixes

- `ServerConfig` chooses the certificate by the cipher suites that the station
  offers. Before, a CSMS with an RSA and an ECDSA certificate without a
  `dnsName` (A00.FR.511) always served the first one, and two of the four cipher
  suites of A00.FR.317 failed for a station that sends the server name.

### Documentation

- `KeyHash.CheckBasic` states that a password of more than 64 bytes is refused
  at once.
- `CONTRIBUTING.md` says when the module path needs the major version, such as
  `/v2`.

### Build System

- `make test-coverage` and `make test-bench` fail on macOS too when a test
  fails.
- `make test-fuzz` fails when a package does not compile. Before, it left out the
  fuzz targets of that package and passed.
- CI also shows the compile errors of `go vet` at their line in the pull request.
- CI shows the last diagnostic of a tool also when its output has no line break
  at the end.
- `scripts/release.sh` also stops for an untracked file, and removes the local
  tag when a hook or a rule declines it at every push address of origin, so the
  release can run again.
- `make api-diff`, the check for a breaking change in CI and the annotations of
  CI handle a base without a `go.mod`, a long list of commits and a file name
  with a comma.

## [v0.2.0] - 2026-12-29

### Features

- `NewBasicAuthPassword` returns a random password for a station of any OCPP
  version: a text for OCPP 2.0.1 and 2.1 (Part 2, A00.FR.205), and its bytes in
  hexadecimal digits for OCPP 1.6.

### Build System

- `scripts/release.sh` stops when the Full tests workflow did not pass for the
  files that it releases.
- CI and the Weekly workflow run the tests on the latest stable Go only. The
  other CI jobs still compile the module with the minimum version in `go.mod`.
- CI runs the short checks in one job. The Weekly workflow runs on Sundays and on
  `release/` branches, not on each merge to `main`. The Dependency Review
  workflow is removed; `govulncheck` still checks each pull request.
- The workflow Weekly is now Full tests, and Weekly Security is now Security.

## [v0.1.1] - 2026-12-28

### Build System

- A release tag must have a signature of the maintainer again.
- `scripts/annotate-go-diagnostics.sh` also works with bash 3.2, the version of
  macOS. Its tests failed there, so `scripts/release.sh` stopped before the tag.
- Dependabot looks for new versions on the first day of every other month, at
  00:00 UTC, and no longer every Monday.

### Documentation

- The links use `ocppws` and `ocppgateway`, the new names of the repositories
  `ocppj-ws` and `ocpp-gateway`.

## [v0.1.0] - 2026-12-26

The first release. The API can change in any version before v1.0.0.

### Features

- Add `Profile`, the security profiles 0 to 3, and `Profile.CheckChange`, the
  rules for a change of profile over OCPP (A00.FR.005 and A05).
- Add `AuthorizationKey`, the HTTP Basic password of a station (A00.FR.205),
  and `KeyHash`, the salted hash that a CSMS stores (A01.FR.08).
  `KeyHash.CheckBasic` checks the Authorization header of a connection
  request.
- Add `HashBasicAuthPassword`, for the password of an OCPP 2.0.1 station
  (A00.FR.205). `KeyHash.CheckBasic` accepts passwords of up to 64 bytes.
- Add `ServerConfig`, the TLS configuration of a CSMS for profiles 2 and 3:
  TLS 1.2 or above, the cipher suites of A00.FR.317, and the checks of a
  server certificate. It accepts a certificate without an organizationName
  (A00.FR.509), so a domain validated certificate from a public CA works.
- Add `StationAuthorities` and `StationSubject.CheckCertificate`, the checks
  of the certificate of a station in profile 3 (A00.FR.403 to A00.FR.405).

### Build System

- A release tag needs no signature for now.
- Add the shared tooling of the evcore Go repositories: CI, Makefile, release
  script, testing policy, docs layout, AGENTS.md and the license files.

### Documentation

- State the job of `ocppsecurity` in the README, AGENTS.md and the package
  comment, and what belongs to other pieces.
