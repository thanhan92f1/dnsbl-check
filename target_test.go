package dnsbl

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestReverseIPv4(t *testing.T) {
	tests := map[string]string{
		"192.0.2.10":      "10.2.0.192",
		"203.0.113.255":   "255.113.0.203",
		"0.0.0.0":         "0.0.0.0",
		"198.51.100.1":    "1.100.51.198",
		"255.255.255.255": "255.255.255.255",
	}
	for in, want := range tests {
		if got := ReverseIPv4(netip.MustParseAddr(in)); got != want {
			t.Errorf("ReverseIPv4(%s) = %q, want %q", in, got, want)
		}
	}
}

func TestReverseIPv6Nibbles(t *testing.T) {
	tests := []struct{ in, want string }{
		// RFC 5782 section 2.4 example.
		{"2001:db8:1:2:3:4:567:89ab", "b.a.9.8.7.6.5.0.4.0.0.0.3.0.0.0.2.0.0.0.1.0.0.0.8.b.d.0.1.0.0.2"},
		{"2001:db8::2", "2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2"},
		{"::1", "1" + strings.Repeat(".0", 31)},
		{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "f" + strings.Repeat(".f", 31)},
	}
	for _, tt := range tests {
		got := ReverseIPv6(netip.MustParseAddr(tt.in))
		if got != tt.want {
			t.Errorf("ReverseIPv6(%s)\n got %q\nwant %q", tt.in, got, tt.want)
		}
		if n := len(strings.Split(got, ".")); n != 32 {
			t.Errorf("ReverseIPv6(%s) has %d labels, want 32", tt.in, n)
		}
	}
}

func TestQueryName(t *testing.T) {
	ipList := &List{Name: "v4only", Zone: "bl.example.net", Type: TypeIP}
	ip6List := &List{Name: "dual", Zone: "bl.example.net.", Type: TypeIP, IPv6: true}
	domList := &List{Name: "dom", Zone: "dbl.example.net", Type: TypeDomain}
	tests := []struct {
		target string
		list   *List
		want   string
		skip   bool
	}{
		{"192.0.2.10", ipList, "10.2.0.192.bl.example.net.", false},
		{"::ffff:192.0.2.10", ipList, "10.2.0.192.bl.example.net.", false},
		{"2001:db8::2", ipList, "", true},
		{"2001:db8::2", ip6List, "2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.bl.example.net.", false},
		{"example.com", ipList, "", true},
		{"Example.COM.", domList, "example.com.dbl.example.net.", false},
		{"mail.example.com", domList, "mail.example.com.dbl.example.net.", false},
		{"192.0.2.10", domList, "", true},
	}
	for _, tt := range tests {
		tgt, err := ParseTarget(tt.target)
		if err != nil {
			t.Fatalf("ParseTarget(%q): %v", tt.target, err)
		}
		got, err := QueryName(tgt, tt.list)
		if tt.skip {
			if !errors.Is(err, ErrSkip) {
				t.Errorf("QueryName(%s, %s) error = %v, want ErrSkip", tt.target, tt.list.Name, err)
			}
			continue
		}
		if err != nil || got != tt.want {
			t.Errorf("QueryName(%s, %s) = %q, %v; want %q", tt.target, tt.list.Name, got, err, tt.want)
		}
	}
}

func TestParseTarget(t *testing.T) {
	tests := []struct {
		in, value, kind string
		wantErr         bool
	}{
		{"192.0.2.1", "192.0.2.1", "ipv4", false},
		{" 192.0.2.1 ", "192.0.2.1", "ipv4", false},
		{"::ffff:198.51.100.7", "198.51.100.7", "ipv4", false},
		{"2001:DB8::1", "2001:db8::1", "ipv6", false},
		{"Example.COM.", "example.com", "domain", false},
		{"_dmarc.example.net", "_dmarc.example.net", "domain", false},
		{"xn--bcher-kva.example", "xn--bcher-kva.example", "domain", false},
		{"test", "test", "domain", false},
		{"", "", "", true},
		{"192.0.2", "", "", true},
		{"256.1.1.1", "", "", true},
		{"fe80::1%eth0", "", "", true},
		{"exa mple.com", "", "", true},
		{"bücher.example", "", "", true},
		{"-bad.example.com", "", "", true},
		{"a..example.com", "", "", true},
		{strings.Repeat("a", 64) + ".example.com", "", "", true},
	}
	for _, tt := range tests {
		got, err := ParseTarget(tt.in)
		if tt.wantErr {
			if err == nil {
				t.Errorf("ParseTarget(%q) = %+v, want error", tt.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseTarget(%q): %v", tt.in, err)
			continue
		}
		if got.Value != tt.value || got.Kind() != tt.kind {
			t.Errorf("ParseTarget(%q) = %q (%s), want %q (%s)", tt.in, got.Value, got.Kind(), tt.value, tt.kind)
		}
	}
}

func TestExpandPrefix(t *testing.T) {
	ts, err := ExpandPrefix("192.0.2.5/30", 256)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, x := range ts {
		got = append(got, x.Value)
	}
	if want := "192.0.2.4 192.0.2.5 192.0.2.6 192.0.2.7"; strings.Join(got, " ") != want {
		t.Errorf("192.0.2.5/30 expanded to %v, want %s", got, want)
	}

	ts, err = ExpandPrefix("2001:db8::/126", 256)
	if err != nil || len(ts) != 4 || ts[3].Value != "2001:db8::3" {
		t.Errorf("2001:db8::/126 = %v, %v", ts, err)
	}
	ts, err = ExpandPrefix("::ffff:192.0.2.0/127", 256)
	if err != nil || len(ts) != 2 || ts[1].Value != "192.0.2.1" || ts[1].Kind() != "ipv4" {
		t.Errorf("::ffff:192.0.2.0/127 = %v, %v", ts, err)
	}
	if ts, err := ExpandPrefix("198.51.100.0/24", 256); err != nil || len(ts) != 256 {
		t.Errorf("/24 with cap 256 = %d targets, %v", len(ts), err)
	}

	for _, s := range []string{"198.51.100.0/23", "2001:db8::/64", "0.0.0.0/0", "::/0"} {
		if _, err := ExpandPrefix(s, 256); err == nil || !strings.Contains(err.Error(), "safety cap") {
			t.Errorf("ExpandPrefix(%s) error = %v, want safety cap error", s, err)
		}
	}
	if _, err := ExpandPrefix("192.0.2.0/33", 256); err == nil {
		t.Error("192.0.2.0/33 accepted")
	}
}

func TestParseTargets(t *testing.T) {
	ts, err := ParseTargets([]string{"192.0.2.1", "", "192.0.2.0/31", "example.com", "EXAMPLE.com", "192.0.2.1"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, x := range ts {
		got = append(got, x.Value)
	}
	if want := "192.0.2.1 192.0.2.0 example.com"; strings.Join(got, " ") != want {
		t.Errorf("got %v, want %s (deduplicated, first occurrence kept)", got, want)
	}
	if _, err := ParseTargets([]string{"192.0.2.0/30"}, 2); err == nil {
		t.Error("cap of 2 accepted a /30")
	}
	if _, err := ParseTargets([]string{"not a target"}, 0); err == nil {
		t.Error("invalid target accepted")
	}
}
