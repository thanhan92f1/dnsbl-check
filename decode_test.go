package dnsbl

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func addrs(ss ...string) []netip.Addr {
	out := make([]netip.Addr, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParseAddr(s)
	}
	return out
}

func TestDecode(t *testing.T) {
	c, err := DecodeCatalogue(strings.NewReader(`{"lists": [
		{"name": "ip", "zone": "bl.example", "type": "ip",
		 "codes": {"127.0.0.2": "spam", "127.0.0.4": "exploit"},
		 "info": {"127.0.0.1": "allow-listed"},
		 "refused": {"127.0.0.255": "blocked"}},
		{"name": "uri", "zone": "uri.example", "type": "domain",
		 "codes": {"127.0.0.64": "exact code wins"},
		 "bits": {"2": "black", "4": "grey", "8": "red"}}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	ip, uri := &c.Lists[0], &c.Lists[1]
	tests := []struct {
		name    string
		list    *List
		in      []netip.Addr
		status  Status
		codes   string // value=meaning, comma separated
		contain string // substring of the first meaning
	}{
		{"no answer", ip, nil, StatusClean, "", ""},
		{"one code", ip, addrs("127.0.0.2"), StatusListed, "127.0.0.2=spam", ""},
		{"two codes sorted", ip, addrs("127.0.0.4", "127.0.0.2"), StatusListed, "127.0.0.2=spam,127.0.0.4=exploit", ""},
		{"duplicates", ip, addrs("127.0.0.2", "127.0.0.2"), StatusListed, "127.0.0.2=spam", ""},
		{"unknown code", ip, addrs("127.0.0.77"), StatusListed, "", "not described"},
		{"info only", ip, addrs("127.0.0.1"), StatusClean, "127.0.0.1=allow-listed", ""},
		{"info plus listing", ip, addrs("127.0.0.1", "127.0.0.2"), StatusListed, "127.0.0.2=spam", ""},
		{"list refused", ip, addrs("127.0.0.255"), StatusRefused, "127.0.0.255=blocked", ""},
		{"public resolver", ip, addrs("127.255.255.254"), StatusRefused, "", "public or open resolvers"},
		{"typo", ip, addrs("127.255.255.252"), StatusRefused, "", "typing error"},
		{"rate limited", ip, addrs("127.255.255.255"), StatusRefused, "", "excessive"},
		{"refused beats listed", ip, addrs("127.0.0.2", "127.255.255.254"), StatusRefused, "", "public"},
		{"outside loopback", ip, addrs("198.51.100.1"), StatusError, "", "outside 127.0.0.0/8"},
		{"ipv6 answer", ip, addrs("2001:db8::1"), StatusError, "", "outside"},
		{"mapped v4", ip, addrs("::ffff:127.0.0.2"), StatusListed, "127.0.0.2=spam", ""},
		{"bits single", uri, addrs("127.0.0.2"), StatusListed, "127.0.0.2=black", ""},
		{"bits combined", uri, addrs("127.0.0.14"), StatusListed, "127.0.0.14=black; grey; red", ""},
		{"bits no match", uri, addrs("127.0.0.16"), StatusListed, "", "not described"},
		{"bits only for 127.0.0.x", uri, addrs("127.0.1.2"), StatusListed, "", "not described"},
		{"exact code before bits", uri, addrs("127.0.0.64"), StatusListed, "127.0.0.64=exact code wins", ""},
	}
	for _, tt := range tests {
		st, codes := tt.list.Decode(tt.in)
		if st != tt.status {
			t.Errorf("%s: status %s, want %s (%v)", tt.name, st, tt.status, codes)
			continue
		}
		var parts []string
		for _, c := range codes {
			parts = append(parts, c.Value+"="+c.Meaning)
		}
		if tt.codes != "" && strings.Join(parts, ",") != tt.codes {
			t.Errorf("%s: codes %q, want %q", tt.name, strings.Join(parts, ","), tt.codes)
		}
		if tt.contain != "" && (len(codes) == 0 || !strings.Contains(codes[0].Meaning, tt.contain)) {
			t.Errorf("%s: codes %v, want first meaning containing %q", tt.name, codes, tt.contain)
		}
	}
}

func TestLimiterSpacing(t *testing.T) {
	l := newLimiter(10)
	now := time.Unix(1000, 0)
	l.now = func() time.Time { return now }
	var got []time.Duration
	for range 4 {
		got = append(got, l.reserve())
	}
	want := []time.Duration{0, 100 * time.Millisecond, 200 * time.Millisecond, 300 * time.Millisecond}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("reservations = %v, want %v", got, want)
		}
	}
	// After an idle period the limiter does not build up a burst.
	now = now.Add(10 * time.Second)
	if d := l.reserve(); d != 0 {
		t.Errorf("after idle: wait %v, want 0", d)
	}
	if d := l.reserve(); d != 100*time.Millisecond {
		t.Errorf("second after idle: wait %v, want 100ms", d)
	}
}

func TestLimiterNilAndCancel(t *testing.T) {
	if newLimiter(0) != nil || newLimiter(-1) != nil {
		t.Error("non-positive qps should disable limiting")
	}
	var l *limiter
	if err := l.Wait(context.Background()); err != nil {
		t.Errorf("nil limiter Wait: %v", err)
	}
	l = newLimiter(0.1) // one query per 10 s
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := l.Wait(ctx); err != nil {
		t.Fatalf("first Wait: %v", err)
	}
	start := time.Now()
	if err := l.Wait(ctx); err == nil {
		t.Error("second Wait did not honour the context")
	}
	if time.Since(start) > 2*time.Second {
		t.Error("Wait blocked past context cancellation")
	}
}
