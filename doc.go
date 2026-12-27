// Package dnsbl checks IP addresses, CIDR ranges and domain names against
// DNS-based blocklists (DNSBL for IP addresses, RHSBL/URI lists for
// domains).
//
// Query names follow RFC 5782: reversed octets for IPv4, reversed nibbles
// for IPv6 and the plain name for domain lists. Answers in 127.0.0.0/8 are
// decoded with a catalogue of lists (see Builtin and DecodeCatalogue) that
// describes each list's return codes, which answers mean "query refused"
// (for example Spamhaus' 127.255.255.254 for queries through public
// resolvers) and where to request removal.
//
// A minimal use:
//
//	res, _ := dnsbl.NewResolver([]string{"127.0.0.1"}, "udp")
//	lists, _ := dnsbl.Builtin().Select(nil, false)
//	targets, _ := dnsbl.ParseTargets([]string{"192.0.2.10", "example.com"}, 0)
//	c := &dnsbl.Checker{Resolver: res, QPS: 20, FetchTXT: true}
//	for _, r := range c.Check(ctx, targets, lists) {
//		fmt.Println(r.Target, r.List, r.Status)
//	}
package dnsbl
