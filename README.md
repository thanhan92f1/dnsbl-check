# dnsbl-check

Check IPv4/IPv6 addresses, CIDR ranges and domain names against DNS-based
blocklists (DNSBL for IP addresses, RHSBL/URI lists for domains), decode what
each list's return codes mean, and report the result as a table, JSON, a
Nagios/Icinga plugin status or Prometheus metrics.

It is a single static binary and a small Go package
(`github.com/thanhan92f1/dnsbl-check`).

## Why

Mail deliverability and hosting abuse work both start with "is this address
(or domain) on a blocklist, which one, and why?". Doing that reliably has a
few traps that simple scripts fall into:

* **Refused queries look like listings.** Spamhaus answers queries that come
  through large public resolvers (8.8.8.8, 1.1.1.1, ...) or that exceed its
  free limits with `127.255.255.254` / `127.255.255.255`, and with
  `127.255.255.252` for a mistyped zone. URIBL and SURBL answer `127.0.0.1`
  to resolvers they block. A naive "any A record means listed" check reports
  every address as blocklisted. dnsbl-check reports these as `refused`, which
  says nothing about the target, and tells you to use your own resolver.
* **Return codes carry meaning.** `127.0.0.10` on Spamhaus ZEN is a PBL
  (dynamic range) entry, not spam; SURBL and URIBL encode several categories
  as bits. The built-in catalogue decodes them.
* **IPv6 needs nibble reversal**, and most lists do not support IPv6 at all.
* **Lists retire.** When a list's domain lapses it may start answering
  everything. Answers outside `127.0.0.0/8` are reported as errors, and
  `--self-test` checks each list's RFC 5782 test points.

## Install

Download a binary for Linux, macOS or Windows from the
[releases page](https://github.com/thanhan92f1/dnsbl-check/releases) and check
it against `SHA256SUMS`:

```sh
sha256sum -c SHA256SUMS --ignore-missing
```

Or build from source with Go 1.22 or later:

```sh
go install github.com/thanhan92f1/dnsbl-check/cmd/dnsbl-check@latest
```

## Use your own resolver

Most blocklists rate-limit or block queries from large shared resolvers, and
several (Spamhaus, URIBL, SURBL) deliberately return "refused" codes to them.
Run a local recursive resolver (Unbound, Knot Resolver, BIND, PowerDNS
Recursor) and point dnsbl-check at it:

```sh
dnsbl-check --resolver 127.0.0.1 192.0.2.10
```

Without `--resolver` the servers in `/etc/resolv.conf` are used. On Windows
`--resolver` is required.

## Usage

```
dnsbl-check [flags] TARGET...
```

A target is an IPv4 or IPv6 address, a CIDR range or a domain name. Targets
can also be read from files (`--file hosts.txt`, `--file -` for stdin; one or
more per line, `#` starts a comment).

```sh
# One address against the default lists
dnsbl-check --resolver 127.0.0.1 192.0.2.10

# A whole /27 (CIDR ranges are expanded; the default cap is 256 addresses)
dnsbl-check --resolver 127.0.0.1 198.51.100.0/27

# Domains are checked against the domain lists (Spamhaus DBL, SURBL, URIBL)
dnsbl-check --resolver 127.0.0.1 example.com mail.example.net

# IPv6 (only lists that support IPv6 are queried; the rest are "skipped")
dnsbl-check --resolver 127.0.0.1 2001:db8::25

# Only some lists, or every list in the catalogue
dnsbl-check --list spamhaus-zen,spamcop 192.0.2.10
dnsbl-check --all 192.0.2.10

# Which lists are known, and do they answer my resolver?
dnsbl-check --show-lists
dnsbl-check --resolver 127.0.0.1 --self-test
```

Example output:

```
TARGET      LIST          STATUS   CODE             DETAIL
192.0.2.10  spamhaus-zen  listed   127.0.0.4        XBL: exploited host (botnet, open proxy, malware) | txt: https://check.spamhaus.org/... | delist: https://check.spamhaus.org/
192.0.2.11  spamhaus-zen  refused  127.255.255.254  query refused: queries through public or open resolvers are blocked, use your own recursive resolver

2 target(s) x 10 list(s): 1 listed, 12 clean, 1 refused, 0 error(s), 6 skipped
```

By default the table shows only listed, refused and failed results; add
`--verbose` to see every result.

### Statuses

| Status    | Meaning |
|-----------|---------|
| `listed`  | the list returned a listing code (decoded via the catalogue; unknown 127.0.0.0/8 codes are still listings) |
| `clean`   | NXDOMAIN, an empty answer, or only informational codes (e.g. Hostkarma's allow-list answer) |
| `refused` | the list refused this resolver (special code or DNS REFUSED); the target may or may not be listed |
| `error`   | timeout, SERVFAIL, or an answer outside 127.0.0.0/8 (retired or hijacked zone) |
| `skipped` | the pair makes no sense (domain on an IP list, IPv6 on an IPv4-only list) |

### Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--format` | `text` | `text`, `json`, `nagios` or `prometheus` |
| `--resolver` | resolv.conf | recursive resolver `host[:port]`, repeatable; tried in order |
| `--net` | `udp` | `udp` or `tcp` to the resolver (truncated UDP answers are retried over TCP) |
| `--list` | default lists | comma-separated list names |
| `--all` | off | every list in the catalogue |
| `--catalogue` | | JSON file merged over the built-in catalogue |
| `--replace-catalogue` | off | use `--catalogue` instead of the built-in lists |
| `--file` | | read targets from a file (`-` = stdin), repeatable |
| `--max-hosts` | `256` | refuse CIDR ranges with more addresses than this |
| `--concurrency` | `8` | queries in flight |
| `--qps` | `20` | total queries per second including TXT lookups (`0` = unlimited) |
| `--timeout` | `5s` | per-query timeout; a list can set its own in the catalogue |
| `--no-txt` | off | do not fetch TXT reasons for listings |
| `--verbose` | off | text format: show clean and skipped results too |
| `--warning`, `--critical` | `1`, `1` | Nagios thresholds (number of listings) |
| `--ignore-errors` | off | Nagios: refused/failed queries do not raise WARNING |
| `--prom-file` | | Prometheus: write atomically to this file |
| `--show-lists` | | print the catalogue and exit |
| `--dump-catalogue` | | print the effective catalogue as JSON and exit |
| `--self-test` | | query each selected list's test points and exit |

Flags may appear before or after the targets.

### Exit status

For `text`, `json` and `prometheus`: `0` nothing listed, `1` at least one
listing, `2` nothing listed but some queries were refused or failed (or a
self-test failed), `3` usage or runtime error.

### Nagios / Icinga

```sh
dnsbl-check --format nagios --resolver 127.0.0.1 --warning 1 --critical 2 192.0.2.10 192.0.2.11
```

```
DNSBL WARNING - 1 listing(s): 192.0.2.10 on spamcop (127.0.0.2) | listed=1;1;2;0 refused=0 errors=0 queries=14
192.0.2.10 spamcop listed: reported as a spam source by SpamCop users | delist: https://www.spamcop.net/bl.shtml
```

Exit codes follow the plugin API: `0` OK, `1` WARNING, `2` CRITICAL, `3`
UNKNOWN. CRITICAL when listings >= `--critical`, WARNING when listings >=
`--warning` or when some queries were refused or failed (unless
`--ignore-errors`), UNKNOWN when no query produced a usable answer or the
command line is invalid. Long output lists every problem, one per line.

### Prometheus (node_exporter textfile collector)

```sh
dnsbl-check --format prometheus --prom-file /var/lib/node_exporter/textfile/dnsbl.prom \
  --resolver 127.0.0.1 --file /etc/dnsbl-check/targets.txt
```

The file is written to a temporary name and renamed, so the collector never
reads a partial file. Metrics:

```
dnsbl_listed{target="192.0.2.10",list="spamcop",zone="bl.spamcop.net"} 1
dnsbl_query_ok{target="192.0.2.10",list="spamcop",zone="bl.spamcop.net",status="listed"} 1
dnsbl_results{status="refused"} 0
dnsbl_check_duration_seconds 1.214
dnsbl_last_run_timestamp_seconds 1767225600
```

`dnsbl_listed` is only emitted when the list actually answered, so a refused
or failed query never shows up as "not listed". Alert on
`dnsbl_listed == 1` and on `dnsbl_query_ok == 0`.

### JSON

`--format json` writes a report with a summary and one object per
target/list pair (`target`, `kind`, `list`, `zone`, `query`, `status`,
`codes[]` with `value` and `meaning`, `txt[]`, `delist_url`, `error`).

## The list catalogue

The catalogue is JSON. `dnsbl-check --dump-catalogue` prints the effective
one, which is a good starting point for your own file.

```json
{
  "lists": [
    {
      "name": "example-bl",
      "zone": "bl.example.net",
      "type": "ip",
      "ipv6": true,
      "default": true,
      "codes":   { "127.0.0.2": "spam source", "127.0.0.3": "exploited host" },
      "bits":    { "2": "category A", "4": "category B" },
      "info":    { "127.0.0.1": "allow-listed (not a listing)" },
      "refused": { "127.0.0.255": "query refused: resolver blocked" },
      "txt": true,
      "timeout": "3s",
      "test_target": "127.0.0.2",
      "delist_url": "https://bl.example.net/remove",
      "website": "https://bl.example.net/",
      "policy": "Free for low-volume, non-commercial use."
    }
  ]
}
```

* `type` is `ip` (reversed octets / IPv6 nibbles) or `domain` (the name is
  prepended to the zone).
* `codes` maps exact answers to meanings. `bits` maps bit values of the last
  octet (for `127.0.0.x` answers) to meanings, for SURBL/URIBL style lists.
  Answers matching neither are reported as listed with an "unknown code"
  meaning.
* `info` answers are positive and not counted as listings.
* `refused` answers mean the query was refused. `127.255.255.252`,
  `127.255.255.254` and `127.255.255.255` are treated as refused on every
  list.
* `test_target` overrides the RFC 5782 positive test point used by
  `--self-test` (`127.0.0.2` for IP lists, `test` for domain lists).

`--catalogue my.json` merges your file over the built-in catalogue: an entry
with the same `name` replaces the built-in one, new names are added, and
`{"name": "spamcop", "disabled": true}` removes a list. This is also how you
add commercial feeds that need a key in the zone name, for example Spamhaus
DQS (`<key>.zen.dq.spamhaus.net`) or Abusix Mail Intelligence. Use
`--replace-catalogue` to ignore the built-in lists entirely.

## Default lists and their usage policies

**Every list has its own terms of use, and you are responsible for following
them.** Most are free only for low-volume and/or non-commercial use; querying
them from a busy mail server, a commercial product or a large monitoring
service usually requires a paid data feed. The summaries below are a
convenience, not legal advice: read each operator's terms before relying on
a list, and keep `--qps` modest.

| Name | Zone | Type | IPv6 | Default | Usage policy (summary) |
|------|------|------|------|---------|------------------------|
| `spamhaus-zen` | zen.spamhaus.org | ip | yes | yes | Free public mirrors only for low-volume, non-commercial use; commercial or high-volume use needs a DQS subscription. Public resolvers are refused (127.255.255.254). |
| `spamhaus-dbl` | dbl.spamhaus.org | domain | | yes | Same terms as ZEN. Querying IP addresses returns 127.0.1.255 (refused). |
| `barracuda` | b.barracudacentral.org | ip | no | yes | Free, but Barracuda asks you to register the DNS servers that query it. |
| `spamcop` | bl.spamcop.net | ip | no | yes | Free; user-report driven, entries expire automatically. |
| `uceprotect-1` | dnsbl-1.uceprotect.net | ip | no | yes | Free for low volume; entries expire, paid expedited delisting is offered. |
| `uceprotect-2` | dnsbl-2.uceprotect.net | ip | no | no | Lists whole allocations, not individual senders. |
| `uceprotect-3` | dnsbl-3.uceprotect.net | ip | no | no | Lists entire ASNs, not individual senders. |
| `psbl` | psbl.surriel.com | ip | no | yes | Free; entries expire, self-service removal. |
| `mailspike` | bl.mailspike.net | ip | no | yes | Free for low-volume, non-commercial use. |
| `dronebl` | dnsbl.dronebl.org | ip | yes | yes | Free; abuse-oriented (drones, proxies, attackers), useful for hosting abuse monitoring. |
| `nixspam` | ix.dnsbl.manitu.net | ip | no | no | Free for low-volume use; check the operator's terms. |
| `hostkarma` | hostkarma.junkemailfilter.com | ip | no | no | Free; combined allow/deny list (127.0.0.1 = allow-listed, not a listing). |
| `surbl` | multi.surbl.org | domain | | yes | Free for small, non-commercial use; commercial/high-volume needs a feed. 127.0.0.1 = blocked. |
| `uribl` | multi.uribl.com | domain | | yes | Free for low volume; commercial/high-volume needs a feed. 127.0.0.1 = resolver blocked. |

SORBS is not included: it shut down in 2024.

## Library use

```go
res, err := dnsbl.NewResolver([]string{"127.0.0.1"}, "udp")
if err != nil { ... }
lists, _ := dnsbl.Builtin().Select(nil, false)
targets, _ := dnsbl.ParseTargets([]string{"192.0.2.10", "example.com"}, 0)
c := &dnsbl.Checker{Resolver: res, QPS: 20, FetchTXT: true}
for _, r := range c.Check(ctx, targets, lists) {
	fmt.Println(r.Target, r.List, r.Status, r.Codes)
}
```

`ReverseIPv4`, `ReverseIPv6` and `QueryName` build query names, `List.Decode`
classifies answers, and `Nagios` / `WritePrometheus` / `WriteJSON` /
`WriteText` render results.

## Limitations

* Results are only as good as your resolver's view. A listing can take time
  to appear or disappear because of DNS caching (TTLs are typically 5 to 60
  minutes).
* The catalogue's code meanings and policies are maintained by hand and can
  go stale when an operator changes its list; please send a pull request.
* Domain targets are not resolved to IP addresses; to check a domain's mail
  servers, look up its MX hosts and pass their addresses.
* Internationalised domain names must be given in punycode (`xn--`) form.
* CIDR expansion is capped (`--max-hosts`, default 256) to protect both you
  and the lists from accidental floods; IPv6 ranges larger than the cap
  cannot be checked address by address anyway.
* DNSSEC is not validated by dnsbl-check; it relies on the resolver.
* There is no built-in scheduler or history: run it from cron/systemd timers
  and keep results in your monitoring system.

## License

Apache-2.0. See [LICENSE](LICENSE).
