# Security policy

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/thanhan92f1/dnsbl-check/security/advisories/new)
("Security" tab, "Report a vulnerability"). Do not open a public issue.

You should get a first response within a week. Please include the command
line and the output.

dnsbl-check only sends ordinary DNS queries. Bugs that make it report a listed
address as clean (for example a refused query decoded as "not listed") are
treated as security relevant, as are crashes on malformed DNS answers or
catalogue files.
