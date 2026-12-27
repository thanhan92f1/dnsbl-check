# Contributing

Thanks for helping. Bug reports with the exact command line and the output of
`dnsbl-check --format json --verbose <targets>` are the most useful thing you
can send. Please replace real addresses with documentation ranges
(`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) if you
prefer not to share them.

## Development

```sh
go vet ./...
go test -race ./...
golangci-lint run
```

Tests serve fake blocklist zones from an in-process DNS server on
`127.0.0.1` and never query real blocklists. If the environment forbids
binding a local UDP port the server-based tests are skipped, not failed.

## Catalogue changes

The built-in catalogue lives in `lists.json`. When adding or changing a list:

* link the operator's own documentation for return codes and usage terms in
  the pull request;
* fill in `policy` with the usage terms in one or two sentences, in
  particular any volume or commercial-use limits;
* put answers that mean "query refused" in `refused`, never in `codes`;
* only mark a list `default` if it is free for low-volume use and widely
  used.

## Pull requests

CI must be green (vet, golangci-lint, tests on Linux and Windows with Go
1.22, 1.23 and stable, gitleaks). Update `CHANGELOG.md` under "Unreleased".
