package dnsbl

import (
	"bytes"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestBuiltinCatalogue(t *testing.T) {
	c := Builtin()
	if len(c.Lists) < 10 {
		t.Fatalf("built-in catalogue has only %d lists", len(c.Lists))
	}
	var defIP, defDomain int
	for _, l := range c.Lists {
		if l.Policy == "" {
			t.Errorf("%s: missing usage policy", l.Name)
		}
		if l.DelistURL == "" && l.Website == "" {
			t.Errorf("%s: neither delist_url nor website", l.Name)
		}
		if len(l.Codes) == 0 && len(l.Bits) == 0 {
			t.Errorf("%s: no return codes described", l.Name)
		}
		if l.Default && l.Type == TypeIP {
			defIP++
		}
		if l.Default && l.Type == TypeDomain {
			defDomain++
		}
		for code := range l.Codes {
			if _, ok := GlobalRefused[code]; ok {
				t.Errorf("%s: code %s collides with a global refused code", l.Name, code)
			}
		}
	}
	if defIP == 0 || defDomain == 0 {
		t.Errorf("default lists: %d IP, %d domain; want both > 0", defIP, defDomain)
	}
	zen, ok := c.Lookup("spamhaus-zen")
	if !ok || !zen.IPv6 || zen.Zone != "zen.spamhaus.org" || !zen.Default {
		t.Errorf("spamhaus-zen = %+v, %v", zen, ok)
	}
	dbl, _ := c.Lookup("spamhaus-dbl")
	if st, _ := dbl.Decode([]netip.Addr{netip.MustParseAddr("127.0.1.255")}); st != StatusRefused {
		t.Errorf("DBL 127.0.1.255 decoded as %s, want refused", st)
	}
	uribl, _ := c.Lookup("uribl")
	if st, _ := uribl.Decode([]netip.Addr{netip.MustParseAddr("127.0.0.1")}); st != StatusRefused {
		t.Errorf("URIBL 127.0.0.1 decoded as %s, want refused", st)
	}
	hk, _ := c.Lookup("hostkarma")
	if st, codes := hk.Decode([]netip.Addr{netip.MustParseAddr("127.0.0.1")}); st != StatusClean || len(codes) != 1 {
		t.Errorf("hostkarma 127.0.0.1 decoded as %s %v, want clean with an info code", st, codes)
	}
	// Builtin must return independent copies.
	c.Lists[0].Name = "changed"
	if Builtin().Lists[0].Name == "changed" {
		t.Error("Builtin shares state between calls")
	}
}

func TestDecodeCatalogueErrors(t *testing.T) {
	tests := map[string]string{
		"syntax":          `{"lists": [`,
		"unknown field":   `{"lists": [{"name": "x", "zone": "bl.example", "type": "ip", "colour": "red"}]}`,
		"missing name":    `{"lists": [{"zone": "bl.example", "type": "ip"}]}`,
		"duplicate":       `{"lists": [{"name": "x", "zone": "a.example", "type": "ip"}, {"name": "x", "zone": "b.example", "type": "ip"}]}`,
		"bad zone":        `{"lists": [{"name": "x", "zone": "nodot", "type": "ip"}]}`,
		"bad type":        `{"lists": [{"name": "x", "zone": "bl.example", "type": "url"}]}`,
		"ipv6 on domain":  `{"lists": [{"name": "x", "zone": "bl.example", "type": "domain", "ipv6": true}]}`,
		"code not 127/8":  `{"lists": [{"name": "x", "zone": "bl.example", "type": "ip", "codes": {"10.0.0.2": "x"}}]}`,
		"code not ip":     `{"lists": [{"name": "x", "zone": "bl.example", "type": "ip", "refused": {"nope": "x"}}]}`,
		"bit zero":        `{"lists": [{"name": "x", "zone": "bl.example", "type": "domain", "bits": {"0": "x"}}]}`,
		"bit too big":     `{"lists": [{"name": "x", "zone": "bl.example", "type": "domain", "bits": {"256": "x"}}]}`,
		"bad timeout":     `{"lists": [{"name": "x", "zone": "bl.example", "type": "ip", "timeout": "soon"}]}`,
		"negative timout": `{"lists": [{"name": "x", "zone": "bl.example", "type": "ip", "timeout": "-1s"}]}`,
		"bad delist":      `{"lists": [{"name": "x", "zone": "bl.example", "type": "ip", "delist_url": "javascript:alert(1)"}]}`,
		"bad test target": `{"lists": [{"name": "x", "zone": "bl.example", "type": "ip", "test_target": "a b"}]}`,
	}
	for name, in := range tests {
		if _, err := DecodeCatalogue(strings.NewReader(in)); err == nil {
			t.Errorf("%s: accepted %s", name, in)
		}
	}
}

func TestDecodeCatalogueNormalises(t *testing.T) {
	c, err := DecodeCatalogue(strings.NewReader(`{"lists": [
		{"name": " x ", "zone": "BL.Example.NET.", "type": "ip", "timeout": "1500ms", "txt": false},
		{"name": "gone", "disabled": true}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	l := c.Lists[0]
	if l.Name != "x" || l.Zone != "bl.example.net" || l.QueryTimeout() != 1500*time.Millisecond || l.WantTXT() {
		t.Errorf("normalised list = %+v", l)
	}
	if !c.Lists[1].Disabled {
		t.Error("disabled entry lost")
	}
}

func TestMergeAndSelect(t *testing.T) {
	base, err := DecodeCatalogue(strings.NewReader(`{"lists": [
		{"name": "a", "zone": "a.example", "type": "ip", "default": true},
		{"name": "b", "zone": "b.example", "type": "ip", "default": true},
		{"name": "c", "zone": "c.example", "type": "domain"}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	over, err := DecodeCatalogue(strings.NewReader(`{"lists": [
		{"name": "b", "disabled": true},
		{"name": "c", "zone": "c2.example", "type": "domain", "default": true},
		{"name": "d", "zone": "d.example", "type": "ip", "codes": {"127.0.0.3": "custom"}},
		{"name": "e", "disabled": true}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	m := base.Merge(over)
	var names []string
	for _, l := range m.Lists {
		names = append(names, l.Name)
	}
	if !reflect.DeepEqual(names, []string{"a", "c", "d"}) {
		t.Fatalf("merged names = %v", names)
	}
	if c, _ := m.Lookup("c"); c.Zone != "c2.example" {
		t.Errorf("override not applied: %+v", c)
	}
	if len(base.Lists) != 3 {
		t.Error("Merge modified its receiver")
	}

	sel := func(names []string, all bool) []string {
		ls, err := m.Select(names, all)
		if err != nil {
			t.Fatalf("Select(%v, %v): %v", names, all, err)
		}
		var out []string
		for _, l := range ls {
			out = append(out, l.Name)
		}
		return out
	}
	if got := sel(nil, false); !reflect.DeepEqual(got, []string{"a", "c"}) {
		t.Errorf("default selection = %v", got)
	}
	if got := sel(nil, true); !reflect.DeepEqual(got, []string{"a", "c", "d"}) {
		t.Errorf("--all selection = %v", got)
	}
	if got := sel([]string{"d", "a"}, false); !reflect.DeepEqual(got, []string{"a", "d"}) {
		t.Errorf("named selection = %v (want catalogue order)", got)
	}
	if _, err := m.Select([]string{"nope"}, false); err == nil {
		t.Error("unknown list accepted")
	}
	if _, err := (&Catalogue{}).Select(nil, false); err == nil {
		t.Error("empty selection accepted")
	}
}

func TestCatalogueRoundTrip(t *testing.T) {
	c := Builtin()
	b, err := c.MarshalIndent()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte("C&C")) {
		t.Error("MarshalIndent escaped HTML characters")
	}
	again, err := DecodeCatalogue(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("re-reading dumped catalogue: %v", err)
	}
	if !reflect.DeepEqual(c, again) {
		t.Error("catalogue changed after a dump/load round trip")
	}
}
