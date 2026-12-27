package dnsbl

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

//go:embed lists.json
var builtinCatalogue []byte

// ListType says what a list indexes.
type ListType string

// List types.
const (
	// TypeIP lists are queried with reversed IPv4 octets or IPv6 nibbles.
	TypeIP ListType = "ip"
	// TypeDomain lists (RHSBL / URI lists) are queried with the domain name.
	TypeDomain ListType = "domain"
)

// List describes one DNS-based blocklist.
//
// Return codes are 127.0.0.0/8 addresses. Codes maps exact answers to a
// meaning, Bits maps bit values of the last octet to a meaning (used by
// SURBL/URIBL style lists that OR several categories together), Info holds
// answers that are positive (allow-list) and therefore not a listing, and
// Refused holds answers that mean the query itself was refused.
type List struct {
	Name       string            `json:"name"`
	Zone       string            `json:"zone"`
	Type       ListType          `json:"type"`
	IPv6       bool              `json:"ipv6,omitempty"`
	Default    bool              `json:"default,omitempty"`
	Codes      map[string]string `json:"codes,omitempty"`
	Bits       map[string]string `json:"bits,omitempty"`
	Info       map[string]string `json:"info,omitempty"`
	Refused    map[string]string `json:"refused,omitempty"`
	TXT        *bool             `json:"txt,omitempty"`
	Timeout    string            `json:"timeout,omitempty"`
	TestTarget string            `json:"test_target,omitempty"`
	DelistURL  string            `json:"delist_url,omitempty"`
	Website    string            `json:"website,omitempty"`
	Policy     string            `json:"policy,omitempty"`
	// Disabled is only meaningful in an override catalogue: it removes the
	// list of the same name from the catalogue it is merged into.
	Disabled bool `json:"disabled,omitempty"`

	timeout time.Duration
	bits    []bitMeaning
}

type bitMeaning struct {
	mask    uint8
	meaning string
}

// Catalogue is an ordered set of lists.
type Catalogue struct {
	Lists []List `json:"lists"`
}

// GlobalRefused are answers that mean "query refused" on every list. They
// follow the Spamhaus convention, which other operators have adopted; no
// list uses them as a listing code.
var GlobalRefused = map[string]string{
	"127.255.255.252": "query refused: typing error in the DNSBL zone name",
	"127.255.255.254": "query refused: queries through public or open resolvers are blocked, use your own recursive resolver",
	"127.255.255.255": "query refused: excessive number of queries from this resolver",
}

// Builtin returns a fresh copy of the catalogue compiled into the package.
func Builtin() *Catalogue {
	c, err := DecodeCatalogue(bytes.NewReader(builtinCatalogue))
	if err != nil {
		panic("dnsbl: built-in catalogue is invalid: " + err.Error())
	}
	return c
}

// DecodeCatalogue reads a JSON catalogue and validates every list in it.
// Unknown fields are rejected so that typos in hand-written overrides do not
// go unnoticed. Entries with "disabled": true need only a name.
func DecodeCatalogue(r io.Reader) (*Catalogue, error) {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	var c Catalogue
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse catalogue: %w", err)
	}
	seen := map[string]bool{}
	for i := range c.Lists {
		l := &c.Lists[i]
		l.Name = strings.TrimSpace(l.Name)
		if l.Name == "" {
			return nil, fmt.Errorf("catalogue entry %d: name is required", i+1)
		}
		if seen[l.Name] {
			return nil, fmt.Errorf("catalogue entry %d: duplicate name %q", i+1, l.Name)
		}
		seen[l.Name] = true
		if l.Disabled {
			continue
		}
		if err := l.prepare(); err != nil {
			return nil, fmt.Errorf("list %q: %w", l.Name, err)
		}
	}
	return &c, nil
}

// Merge returns a new catalogue in which every list of o replaces the list
// of the same name in c (or is appended if c has no such list), and lists
// marked disabled in o are removed.
func (c *Catalogue) Merge(o *Catalogue) *Catalogue {
	over := map[string]List{}
	for _, l := range o.Lists {
		over[l.Name] = l
	}
	out := &Catalogue{}
	used := map[string]bool{}
	for _, l := range c.Lists {
		if r, ok := over[l.Name]; ok {
			used[l.Name] = true
			if r.Disabled {
				continue
			}
			l = r
		}
		out.Lists = append(out.Lists, l)
	}
	for _, l := range o.Lists {
		if !used[l.Name] && !l.Disabled {
			out.Lists = append(out.Lists, l)
		}
	}
	return out
}

// Lookup returns the list with the given name.
func (c *Catalogue) Lookup(name string) (List, bool) {
	for _, l := range c.Lists {
		if l.Name == name {
			return l, true
		}
	}
	return List{}, false
}

// Select returns the lists named in names, in catalogue order. With no
// names it returns every list when all is true and the default lists
// otherwise.
func (c *Catalogue) Select(names []string, all bool) ([]List, error) {
	if len(names) == 0 {
		var out []List
		for _, l := range c.Lists {
			if all || l.Default {
				out = append(out, l)
			}
		}
		if len(out) == 0 {
			return nil, errors.New("no lists selected")
		}
		return out, nil
	}
	want := map[string]bool{}
	for _, n := range names {
		if _, ok := c.Lookup(n); !ok {
			return nil, fmt.Errorf("unknown list %q (see --show-lists)", n)
		}
		want[n] = true
	}
	var out []List
	for _, l := range c.Lists {
		if want[l.Name] {
			out = append(out, l)
		}
	}
	return out, nil
}

// MarshalIndent encodes the catalogue as indented JSON in the same format
// DecodeCatalogue reads, e.g. as a starting point for an override file.
func (c *Catalogue) MarshalIndent() ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(c); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// WantTXT reports whether TXT reasons should be fetched for listings.
func (l *List) WantTXT() bool { return l.TXT == nil || *l.TXT }

// QueryTimeout returns the per-list timeout, or 0 if the list has none.
func (l *List) QueryTimeout() time.Duration { return l.timeout }

func (l *List) prepare() error {
	zone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(l.Zone), "."))
	if _, ok := dns.IsDomainName(zone); !ok || !strings.Contains(zone, ".") {
		return fmt.Errorf("invalid zone %q", l.Zone)
	}
	l.Zone = zone
	switch l.Type {
	case TypeIP:
	case TypeDomain:
		if l.IPv6 {
			return errors.New(`"ipv6" only applies to lists of type "ip"`)
		}
	default:
		return fmt.Errorf(`type must be "ip" or "domain", got %q`, l.Type)
	}
	for field, m := range map[string]map[string]string{"codes": l.Codes, "info": l.Info, "refused": l.Refused} {
		for k := range m {
			if err := checkLoopback(k); err != nil {
				return fmt.Errorf("%s: %w", field, err)
			}
		}
	}
	l.bits = l.bits[:0]
	for k, v := range l.Bits {
		n, err := strconv.ParseUint(k, 10, 8)
		if err != nil || n == 0 {
			return fmt.Errorf("bits: %q is not a value between 1 and 255", k)
		}
		l.bits = append(l.bits, bitMeaning{mask: uint8(n), meaning: v})
	}
	sort.Slice(l.bits, func(i, j int) bool { return l.bits[i].mask < l.bits[j].mask })
	l.timeout = 0
	if l.Timeout != "" {
		d, err := time.ParseDuration(l.Timeout)
		if err != nil || d <= 0 {
			return fmt.Errorf("invalid timeout %q", l.Timeout)
		}
		l.timeout = d
	}
	if u := l.DelistURL; u != "" && !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
		return fmt.Errorf("delist_url %q is not an http(s) URL", u)
	}
	if l.TestTarget != "" {
		if _, err := ParseTarget(l.TestTarget); err != nil {
			return fmt.Errorf("test_target: %w", err)
		}
	}
	return nil
}

func checkLoopback(s string) error {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() || a.As4()[0] != 127 {
		return fmt.Errorf("%q is not an address in 127.0.0.0/8", s)
	}
	return nil
}
