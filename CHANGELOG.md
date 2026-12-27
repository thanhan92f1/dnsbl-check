# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-27

### Added

- Checks for IPv4 and IPv6 addresses, CIDR ranges (expanded with a
  configurable safety cap, default 256 addresses) and domain names.
- RFC 5782 query names: reversed octets for IPv4, reversed nibbles for IPv6,
  plain names for domain lists.
- Built-in JSON catalogue of 14 lists with return-code meanings (exact,
  bitmask and informational codes), refused codes, delisting URLs and usage
  policy summaries; user catalogues can override, extend or disable lists.
- Detection of refused queries (Spamhaus 127.255.255.252/254/255, URIBL and
  SURBL 127.0.0.1, DNS REFUSED), reported separately from listings.
- Answers outside 127.0.0.0/8 reported as errors (retired or hijacked zones).
- Concurrent lookups with a global queries-per-second limit, per-query and
  per-list timeouts, configurable resolvers over UDP or TCP.
- TXT reasons for listings.
- `--self-test` that queries each list's RFC 5782 test points.
- Output as a text table, JSON, Nagios/Icinga plugin status with performance
  data, and Prometheus text format with atomic `--prom-file` writes.
- Release binaries for Linux (amd64, arm64), macOS (amd64, arm64) and
  Windows (amd64) with SHA256SUMS.

[Unreleased]: https://github.com/thanhan92f1/dnsbl-check/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/dnsbl-check/releases/tag/v0.1.0
