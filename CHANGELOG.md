# Changelog

## Unreleased

## v0.3.0 - 2026-12-24

### Changed

- Building from source now needs Go 1.26.12 or later (was 1.26.11). Go 1.26.12 fixes the `net/http` advisories GO-2026-7049, GO-2026-7051 and GO-2026-7052, which govulncheck finds reachable from onionscan on the earlier patch.
- CI runs the E2E suite with the latest atago release instead of a pinned version.
- `golang.org/x/net` is updated from v0.63.0 to v0.65.0, the fixed version for CVE-2026-97047 and CVE-2026-97044 that Trivy reports against `go.mod`. The copy of this code inside the Go standard library is fixed by the Go toolchain; release binaries are built with the latest stable Go.

### Fixed

- `onionscan scan --json` prints only the report to stdout, so the output can be piped to a JSON parser. Progress messages such as `Scanning ...` now go to stderr, in every output format.
- A service whose ports all refuse the connection is reported as unreachable. Before, its status was `Complete` with 0 findings, the same as a service without problems. JSON reports have a new `unreachable` key at the top level and in `simple_report`. The exit code is still 0.
- Scans report findings that used to be dropped as duplicates of another one, for example a missing `X-Frame-Options` or `X-Content-Type-Options` header and the SMTP banner.
- Every finding from the HTTP, TLS, SSH, FTP, SMTP and database checks has a `type` in JSON reports, where it was empty before. Because of this, the first `onionscan compare` against a scan made by an earlier version lists these findings once as resolved and once as new.
- Reports list the detected services when there are findings. Markdown reports said `No network services detected.` as soon as a scan had one finding, and the terminal report left the section out.
- Markdown reports show a recommendation for the findings that have one. The column always held `-` before. JSON findings now carry `impact` and `recommendation` too.
- Reports no longer suggest coin mixers for Bitcoin and Ethereum addresses.
- Links such as `JavaScript:void(0)`, `MailTo:` or `vbscript:` are no longer collected as pages. Only the lowercase spellings of `javascript:`, `mailto:`, `tel:` and `data:` were skipped.
- A host that only ends in `postman.com`, such as `notpostman.com`, is no longer reported as a Postman collection.
- Credentials in a URL, such as `postgres://user:password@db.example.net/orders`, are no longer reported as an email address. The finding was wrong, and it put the password in the report and the scan history.

## v0.2.7 - 2026-11-19

### Changed

- CI scans the repository with gosec and Trivy on every pull request (Trivy covers dependency vulnerabilities, committed secrets and misconfigurations, and also runs daily). Workflow actions are recorded in `.github/workflows/actions.lock`, which CI verifies against the pinned commits.
- Building from source now needs Go 1.26.11 or later (was 1.26.10). Go 1.26.11 fixes the `net/http` advisory GO-2026-6859, which govulncheck finds reachable from onionscan on the earlier patch.
- Updated dependencies: `golang.org/x/net` v0.63.0, `golang.org/x/text` v0.44.0, `golang.org/x/sync` v0.25.0, `modernc.org/sqlite` v1.62.0 and `github.com/nao1215/markdown` v1.1.2. `github.com/spf13/pflag` stays at v1.0.10 because v1.1.0 prints every boolean flag as `--flag[=true|false]` in the help text.
- CI scans pull requests and pushes to main for committed secrets with gitleaks (runs started by Dependabot are skipped), and runs the E2E suite with atago v0.26.3 and the benchmarks with himorime v0.6.1.

### Fixed

- `onionscan compare` lists new and resolved findings in the order the scans reported them. Before, the order changed from one run to the next on the same scan history, so two runs of the same comparison printed different text, JSON and Markdown.
- `onionscan compare` no longer treats two different findings as the same one when a value or location contains `|`. The finding's type, value and location were joined with `|` to match findings across scans, so a finding with value `a|b` at `c` and one with value `a` at `b|c` were counted as unchanged instead of resolved and new.
- The secure logger now redacts values behind a `slog.LogValuer`. It checked an attribute before the value was resolved, so a type that logs itself as a group with a `password` field, or as a bearer-token string, was written to the verbose log in clear.

## v0.2.6 - 2026-11-09

### Changed

- Building from source now needs Go 1.26.10 or later (was 1.26.6). Go 1.26.9 fixes standard library advisories in `net/http`, `net/textproto` and `crypto/tls` that this program reaches (GO-2026-6607, GO-2026-6608, GO-2026-6617 and others), and Go 1.26.10 adds the `crypto/x509` intermediate-certificate denylist (GO-2026-6809). Prebuilt binaries are unaffected.
- Updated dependencies, including `golang.org/x/net` v0.60.0 for GO-2026-6617, `modernc.org/sqlite` v1.60.1, `github.com/nao1215/tornago` v0.4.3 and `github.com/nao1215/markdown` v1.1.1.
- Release archives and Linux packages now include the license texts of the linked dependencies under THIRD_PARTY_LICENSES/. CI checks dependency licenses on Linux, Windows, and macOS.
- Dependencies: modernc.org/libc v1.79.0, modernc.org/sqlite v1.61.1.

## v0.2.5 - 2026-09-28

### Changed

- Releases are signed and ship with SLSA build provenance. `checksums.txt` is signed with cosign (keyless), producing `checksums.txt.sigstore.json`, and SLSA build provenance is attached as `multiple.intoto.jsonl`, which `slsa-verifier verify-artifact` checks against a downloaded archive. The release run verifies every published archive against it before finishing.
- Building from source now needs Go 1.26.6 or later (was 1.26.0). Earlier 1.26 patch releases have standard library advisories that this program reaches, in `net/http`, `net/url`, `crypto/tls` and `encoding/asn1`; the new govulncheck workflow scans the floor and the newest Go every day. Prebuilt binaries are unaffected.
- Every release archive now ships an SPDX SBOM generated by syft (`<archive>.sbom.json`), and the archives, Linux packages and `checksums.txt` carry a GitHub build provenance attestation that `gh attestation verify` checks. The README has a new Verifying release integrity section with the cosign, `gh attestation verify` and `slsa-verifier` commands.

### Fixed

- Internal parsers found by the new fuzz tests: the v2 address extractor no longer reports the last 16 characters of a v3 address as a deprecated v2 address when the v3 address appears more than once, the HTML parser classifies links to upper-case `.ONION` hosts as onion links instead of clearnet links, and it drops hrefs such as `//0::` whose resolved URL cannot be parsed instead of reporting them as unclassified links. None of these reached scan reports.
- Links, scripts and images pointing at another onion service with an explicit port (`http://x.onion:8080/`) or a trailing dot (`http://x.onion./`) are no longer reported as `clearnet_link`, `external_script` or `external_image` findings or listed as related clearnet domains. Clearnet domains are now reported without their port and IPv6 brackets, so `example.com` and `example.com:8080` count as one domain.
- The EXIF and PDF analyzers compare host names case-insensitively and ignore a trailing dot, so images and PDFs on the target written as `http://TARGET.ONION/` or `http://target.onion./`, and on other onion services when external fetching is enabled, are analyzed instead of silently skipped. Clearnet hosts are still never fetched, and a URL without a host is now refused even when the hidden service name is empty.

## v0.2.4 - 2026-09-21

### Changed

- Building from source now needs Go 1.26 or later (was 1.25). golang.org/x/net, x/sync and x/text, which this update takes, declare `go 1.26.0`, and Go 1.26 and 1.27 are the two releases the Go team still supports. Prebuilt binaries are unaffected.

## v0.2.3 - 2026-09-12

### Changed

- Dependencies updated (`github.com/nao1215/tornago` 0.4.0 to 0.4.1, `modernc.org/sqlite` 1.56.0 to 1.57.0, `github.com/golang/geo`, `github.com/go-errors/errors`, `github.com/fatih/color`, `github.com/spf13/pflag` and the tablewriter chain), holding `modernc.org/libc` at the version `modernc.org/sqlite` declares. The `go` directive stays at 1.25.0.
- The unit-test matrix runs the newest Go release alongside the go.mod floor, and the coverage and release jobs build with the current stable toolchain instead of the floor.
- Dependencies updated again on 2026-09-12: `modernc.org/sqlite` 1.58.0, `modernc.org/libc` 1.75.7, `github.com/mattn/go-runewidth` 0.0.30, `github.com/stretchr/testify` 1.12.1 and `github.com/jessevdk/go-flags` 1.6.1. The golang.org/x bumps are not taken: that family now declares `go 1.26.0`, and the floor here is 1.25.0.
- The E2E suite runs with atago v0.22.0. The five scenarios were run locally against a tornago-hosted onion service before the pin moved.

### Removed

- The Go Report Card badge. The service is retired and its badge now answers `go report: retired`, which is a line of README saying nothing about this repository.

## v0.2.2 - 2026-08-23

### Fixed

- Prevent canceled non-HTTP protocol scans from retaining blocked dial goroutines by requiring context-aware proxy dialers.
- Inject version, commit, and build date into the CLI variables used by release binaries.
- Make Tor-backed E2E coverage resilient to transient circuit construction failures.

### Changed

- Add a tornago-hosted onion fixture and five atago scenarios covering version, init, scan, compare, batch, external Tor, and embedded Tor behavior.
- Combine unit and E2E coverage across production packages and raise the enforced threshold to 95%.
- Expand boundary and failure-path tests across the CLI, crawler, database, deanonymization analyzers, model, pipeline, protocols, reports, and Tor client.
- Migrate the GoReleaser configuration to schema version 2 and the current Homebrew cask format.
- Use the standard library SHA-3 implementation for Tor v3 checksum validation.

### Dependencies

- Update actions/checkout and actions/setup-go to version 7.
- Update github.com/nao1215/markdown to 1.0.0.
- Update modernc.org/sqlite to 1.56.0.
- Update golang.org/x/crypto to 0.55.0, golang.org/x/net to 0.58.0, golang.org/x/sync to 0.22.0, and golang.org/x/text to 0.41.0.

[Full changes](https://github.com/nao1215/onionscan/compare/v0.2.1...v0.2.2)
