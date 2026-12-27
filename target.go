package dnsbl

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/miekg/dns"
)

// DefaultMaxHosts is the default number of addresses a single CIDR range
// may expand to.
const DefaultMaxHosts = 256

// Target is one thing to look up: an IP address or a domain name.
type Target struct {
	// Value is the canonical text form (lower-case domain, compressed IP).
	Value string
	// Addr is valid for IP targets and the zero value for domains.
	Addr netip.Addr
}

// IsDomain reports whether the target is a domain name.
func (t Target) IsDomain() bool { return !t.Addr.IsValid() }

// Kind returns "ipv4", "ipv6" or "domain".
func (t Target) Kind() string {
	switch {
	case t.IsDomain():
		return "domain"
	case t.Addr.Is4():
		return "ipv4"
	default:
		return "ipv6"
	}
}

func (t Target) String() string { return t.Value }

// ParseTarget parses a single IP address or domain name.
// IPv4-mapped IPv6 addresses are treated as IPv4.
func ParseTarget(s string) (Target, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Target{}, errors.New("empty target")
	}
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" {
			return Target{}, fmt.Errorf("%q: zoned IPv6 addresses are not supported", s)
		}
		a = a.Unmap()
		return Target{Value: a.String(), Addr: a}, nil
	}
	d := strings.ToLower(strings.TrimSuffix(s, "."))
	if d == "" {
		return Target{}, fmt.Errorf("%q is not an IP address or domain name", s)
	}
	allNumeric := true
	for _, label := range strings.Split(d, ".") {
		if label == "" {
			return Target{}, fmt.Errorf("%q: empty label", s)
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return Target{}, fmt.Errorf("%q: label %q starts or ends with a hyphen", s, label)
		}
		for _, r := range label {
			switch {
			case r >= '0' && r <= '9':
			case r >= 'a' && r <= 'z', r == '-', r == '_':
				allNumeric = false
			case r > 0x7f:
				return Target{}, fmt.Errorf("%q: internationalised names must be given in punycode (xn--) form", s)
			default:
				return Target{}, fmt.Errorf("%q: invalid character %q", s, r)
			}
		}
	}
	if allNumeric {
		return Target{}, fmt.Errorf("%q is not a valid IP address", s)
	}
	if _, ok := dns.IsDomainName(d); !ok {
		return Target{}, fmt.Errorf("%q is not a valid domain name", s)
	}
	return Target{Value: d}, nil
}

// ParseTargets parses IP addresses, CIDR ranges and domain names. A CIDR
// range is expanded to every address it contains; ranges larger than
// maxHosts addresses are rejected (maxHosts <= 0 means DefaultMaxHosts).
// Duplicates are removed, keeping the first occurrence.
func ParseTargets(args []string, maxHosts int) ([]Target, error) {
	if maxHosts <= 0 {
		maxHosts = DefaultMaxHosts
	}
	var out []Target
	seen := map[string]bool{}
	add := func(t Target) {
		if !seen[t.Value] {
			seen[t.Value] = true
			out = append(out, t)
		}
	}
	for _, arg := range args {
		arg = strings.TrimSpace(arg)
		if arg == "" {
			continue
		}
		if strings.Contains(arg, "/") {
			ts, err := ExpandPrefix(arg, maxHosts)
			if err != nil {
				return nil, err
			}
			for _, t := range ts {
				add(t)
			}
			continue
		}
		t, err := ParseTarget(arg)
		if err != nil {
			return nil, err
		}
		add(t)
	}
	return out, nil
}

// ExpandPrefix expands a CIDR range into its addresses. It refuses ranges
// with more than maxHosts addresses.
func ExpandPrefix(s string, maxHosts int) ([]Target, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR range %q", s)
	}
	if p.Addr().Is4In6() {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		if !p.IsValid() {
			return nil, fmt.Errorf("invalid CIDR range %q", s)
		}
	}
	p = p.Masked()
	hostBits := p.Addr().BitLen() - p.Bits()
	if hostBits >= 31 || 1<<hostBits > maxHosts {
		return nil, fmt.Errorf("%s contains 2^%d addresses, more than the safety cap of %d (raise --max-hosts or split the range)", p, hostBits, maxHosts)
	}
	n := 1 << hostBits
	out := make([]Target, 0, n)
	a := p.Addr()
	for range n {
		out = append(out, Target{Value: a.String(), Addr: a})
		a = a.Next()
	}
	return out, nil
}

// ErrSkip is returned by QueryName when a target cannot be checked against
// a list (for example an IPv6 address against an IPv4-only list).
var ErrSkip = errors.New("not applicable")

const hexDigits = "0123456789abcdef"

// ReverseIPv4 returns the octets of an IPv4 address in reverse order,
// e.g. "2.0.0.192" for 192.0.2.2.
func ReverseIPv4(a netip.Addr) string {
	b := a.As4()
	return fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
}

// ReverseIPv6 returns the 32 nibbles of an IPv6 address in reverse order,
// separated by dots (RFC 5782 section 2.4).
func ReverseIPv6(a netip.Addr) string {
	b := a.As16()
	var sb strings.Builder
	sb.Grow(63)
	for i := 15; i >= 0; i-- {
		if i != 15 {
			sb.WriteByte('.')
		}
		sb.WriteByte(hexDigits[b[i]&0x0f])
		sb.WriteByte('.')
		sb.WriteByte(hexDigits[b[i]>>4])
	}
	return sb.String()
}

// QueryName builds the fully qualified name to query for target t on list
// l. It returns an error wrapping ErrSkip if the combination makes no sense.
func QueryName(t Target, l *List) (string, error) {
	zone := strings.TrimSuffix(l.Zone, ".")
	switch l.Type {
	case TypeIP:
		switch {
		case t.IsDomain():
			return "", fmt.Errorf("%w: %s is an IP list and %s is a domain", ErrSkip, l.Name, t.Value)
		case t.Addr.Is4():
			return ReverseIPv4(t.Addr) + "." + zone + ".", nil
		case !l.IPv6:
			return "", fmt.Errorf("%w: %s does not support IPv6", ErrSkip, l.Name)
		default:
			return ReverseIPv6(t.Addr) + "." + zone + ".", nil
		}
	case TypeDomain:
		if !t.IsDomain() {
			return "", fmt.Errorf("%w: %s is a domain list and %s is an IP address", ErrSkip, l.Name, t.Value)
		}
		return t.Value + "." + zone + ".", nil
	default:
		return "", fmt.Errorf("list %s has unknown type %q", l.Name, l.Type)
	}
}
