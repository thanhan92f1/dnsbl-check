package dnsbl

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func newTestChecker(t *testing.T, z *fakeZone) *Checker {
	t.Helper()
	addr := startServer(t, z)
	res, err := NewResolver([]string{addr}, "udp")
	if err != nil {
		t.Fatal(err)
	}
	return &Checker{Resolver: res, Concurrency: 4, Timeout: 2 * time.Second, FetchTXT: true}
}

func mustTargets(t *testing.T, ss ...string) []Target {
	t.Helper()
	ts, err := ParseTargets(ss, 0)
	if err != nil {
		t.Fatal(err)
	}
	return ts
}

func TestCheckAgainstFakeZone(t *testing.T) {
	z := newTestZone()
	c := newTestChecker(t, z)
	lists := testLists(t)[:2] // fake (ip) and fakedom (domain)
	targets := mustTargets(t,
		"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5",
		"192.0.2.6", "192.0.2.7", "192.0.2.8", "2001:db8::2",
		"example.com", "example.net", "example.org")
	rs := c.Check(context.Background(), targets, lists)
	if len(rs) != len(targets)*len(lists) {
		t.Fatalf("got %d results, want %d", len(rs), len(targets)*len(lists))
	}
	got := map[string]Result{}
	for i, r := range rs {
		// Ordered by target, then list.
		if wantT, wantL := targets[i/2].Value, lists[i%2].Name; r.Target != wantT || r.List != wantL {
			t.Fatalf("result %d is %s/%s, want %s/%s", i, r.Target, r.List, wantT, wantL)
		}
		got[r.Target+"/"+r.List] = r
	}
	tests := []struct {
		key    string
		status Status
		codes  string
	}{
		{"192.0.2.1/fake", StatusClean, ""},
		{"192.0.2.2/fake", StatusListed, "127.0.0.2"},
		{"192.0.2.3/fake", StatusListed, "127.0.0.2,127.0.0.4"},
		{"192.0.2.4/fake", StatusRefused, "127.255.255.254"},
		{"192.0.2.5/fake", StatusError, ""},
		{"192.0.2.6/fake", StatusError, "198.51.100.1"},
		{"192.0.2.7/fake", StatusListed, "127.0.0.99"},
		{"192.0.2.8/fake", StatusRefused, ""},
		{"2001:db8::2/fake", StatusListed, "127.0.0.2"},
		{"192.0.2.2/fakedom", StatusSkipped, ""},
		{"example.com/fake", StatusSkipped, ""},
		{"example.com/fakedom", StatusListed, "127.0.0.6"},
		{"example.net/fakedom", StatusRefused, "127.0.0.1"},
		{"example.org/fakedom", StatusClean, ""},
	}
	for _, tt := range tests {
		r := got[tt.key]
		if r.Status != tt.status || codeValues(r.Codes) != tt.codes {
			t.Errorf("%s: %s %q (err %q), want %s %q", tt.key, r.Status, codeValues(r.Codes), r.Error, tt.status, tt.codes)
		}
	}

	listed := got["192.0.2.2/fake"]
	if listed.Query != "2.2.0.192.bl.test." {
		t.Errorf("query name = %q", listed.Query)
	}
	if !reflect.DeepEqual(listed.TXT, []string{"Listed for spam, see https://bl.test/192.0.2.2"}) {
		t.Errorf("TXT = %q", listed.TXT)
	}
	if listed.DelistURL != "https://bl.test/remove" {
		t.Errorf("delist URL = %q", listed.DelistURL)
	}
	if got["192.0.2.1/fake"].DelistURL != "" {
		t.Error("delist URL set on a clean result")
	}
	if e := got["192.0.2.5/fake"].Error; !strings.Contains(e, "SERVFAIL") {
		t.Errorf("SERVFAIL error = %q", e)
	}
	if e := got["192.0.2.6/fake"].Error; !strings.Contains(e, "outside 127.0.0.0/8") {
		t.Errorf("bogus answer error = %q", e)
	}
	if m := got["example.com/fakedom"].Codes[0].Meaning; m != "black; grey" {
		t.Errorf("bitmask meaning = %q", m)
	}
	if e := got["192.0.2.2/fakedom"].Error; !strings.Contains(e, "domain list") {
		t.Errorf("skip reason = %q", e)
	}

	// Skipped pairs must not reach the wire; TXT only for listings.
	var txt int
	for _, q := range z.seen() {
		if strings.Contains(q, "example.com.bl.test") || strings.Contains(q, "192.dbl.test") {
			t.Errorf("skipped pair was queried: %s", q)
		}
		if strings.HasPrefix(q, "TXT ") {
			txt++
		}
	}
	if s := Summarize(rs); txt != s.Listed {
		t.Errorf("%d TXT queries for %d listings", txt, s.Listed)
	}

	s := Summarize(rs)
	want := Summary{Targets: 12, Lists: 2, Queries: 12, Clean: 2, Listed: 5, Refused: 3, Errors: 2, Skipped: 12, ListedTargets: 5}
	if s != want {
		t.Errorf("summary = %+v\nwant      %+v", s, want)
	}
}

func TestCheckWithoutTXT(t *testing.T) {
	z := newTestZone()
	c := newTestChecker(t, z)
	c.FetchTXT = false
	rs := c.Check(context.Background(), mustTargets(t, "192.0.2.2"), testLists(t)[:1])
	if rs[0].Status != StatusListed || rs[0].TXT != nil {
		t.Errorf("result = %+v", rs[0])
	}
	for _, q := range z.seen() {
		if strings.HasPrefix(q, "TXT") {
			t.Errorf("TXT queried although disabled: %s", q)
		}
	}
}

func TestCheckPerListTimeout(t *testing.T) {
	z := newTestZone()
	c := newTestChecker(t, z)
	c.Timeout = 10 * time.Second // the list's own 200ms must win
	slow := testLists(t)[2]
	start := time.Now()
	rs := c.Check(context.Background(), mustTargets(t, "192.0.2.1"), []List{slow})
	if rs[0].Status != StatusError || !strings.Contains(rs[0].Error, "timeout after 200ms") {
		t.Errorf("result = %+v", rs[0])
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %v, per-list timeout not applied", d)
	}
}

func TestCheckRateLimit(t *testing.T) {
	z := newTestZone()
	c := newTestChecker(t, z)
	c.QPS = 50 // 20ms apart
	c.Concurrency = 8
	targets := mustTargets(t, "198.51.100.0/29", "203.0.113.0/31") // 10 clean addresses
	start := time.Now()
	rs := c.Check(context.Background(), targets, testLists(t)[:1])
	elapsed := time.Since(start)
	if len(rs) != 10 {
		t.Fatalf("%d results", len(rs))
	}
	for _, r := range rs {
		if r.Status != StatusClean {
			t.Errorf("%s: %s %s", r.Target, r.Status, r.Error)
		}
	}
	if elapsed < 150*time.Millisecond {
		t.Errorf("10 queries at 50 qps took %v, want >= 180ms", elapsed)
	}
}

func TestCheckCancelled(t *testing.T) {
	z := newTestZone()
	c := newTestChecker(t, z)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rs := c.Check(ctx, mustTargets(t, "192.0.2.2"), testLists(t)[:1])
	if rs[0].Status != StatusError {
		t.Errorf("cancelled check = %+v", rs[0])
	}
}

func TestCheckNoResolver(t *testing.T) {
	c := &Checker{}
	rs := c.Check(context.Background(), mustTargets(t, "192.0.2.2"), testLists(t)[:1])
	if rs[0].Status != StatusError || !strings.Contains(rs[0].Error, "no resolver") {
		t.Errorf("result = %+v", rs[0])
	}
	if rs := c.Check(context.Background(), nil, testLists(t)); len(rs) != 0 {
		t.Errorf("no targets gave %d results", len(rs))
	}
}

func TestSelfTest(t *testing.T) {
	z := newTestZone()
	c := newTestChecker(t, z)
	lists := testLists(t)
	broken := List{Name: "broken", Zone: "broken.test", Type: TypeIP}
	everything := List{Name: "everything", Zone: "all.test", Type: TypeIP}
	refusing := List{Name: "refusing", Zone: "bl.test", Type: TypeIP, TestTarget: "192.0.2.4"}
	rs := c.SelfTest(context.Background(), append(lists, broken, everything, refusing))
	byName := map[string]SelfTestResult{}
	for _, r := range rs {
		byName[r.List] = r
	}
	if r := byName["fake"]; !r.OK || !strings.Contains(r.Detail, "127.0.0.2 listed") {
		t.Errorf("fake self-test = %+v", r)
	}
	if r := byName["fakedom"]; !r.OK || !strings.Contains(r.Detail, "test listed") {
		t.Errorf("fakedom self-test = %+v", r)
	}
	if r := byName["slow"]; r.OK || r.Status != StatusError || !strings.Contains(r.Detail, "timeout") {
		t.Errorf("slow self-test = %+v", r)
	}
	if r := byName["broken"]; r.OK || !strings.Contains(r.Detail, "not listed") {
		t.Errorf("broken self-test = %+v", r)
	}
	if r := byName["everything"]; r.OK || r.Status != StatusListed || !strings.Contains(r.Detail, "negative") {
		t.Errorf("listing-everything self-test = %+v", r)
	}
	if r := byName["refusing"]; r.OK || r.Status != StatusRefused || !strings.Contains(r.Detail, "127.255.255.254") {
		t.Errorf("refused self-test = %+v", r)
	}
}

func TestNewResolver(t *testing.T) {
	tests := map[string]string{
		"192.0.2.53":         "192.0.2.53:53",
		"192.0.2.53:5353":    "192.0.2.53:5353",
		"2001:db8::53":       "[2001:db8::53]:53",
		"[2001:db8::53]":     "[2001:db8::53]:53",
		"[2001:db8::53]:853": "[2001:db8::53]:853",
		"dns.example.net":    "dns.example.net:53",
		"dns.example.net:54": "dns.example.net:54",
	}
	for in, want := range tests {
		r, err := NewResolver([]string{in}, "")
		if err != nil || r.Servers[0] != want || r.Net != "udp" {
			t.Errorf("NewResolver(%q) = %+v, %v; want %s", in, r, err, want)
		}
	}
	for _, bad := range []string{"", ":53", "192.0.2.1:"} {
		if _, err := NewResolver([]string{bad}, "udp"); err == nil {
			t.Errorf("NewResolver(%q) accepted", bad)
		}
	}
	if _, err := NewResolver([]string{"192.0.2.53"}, "quic"); err == nil {
		t.Error("unknown network accepted")
	}
}

func TestSystemServers(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(p, []byte("# test\nnameserver 192.0.2.53\nnameserver 2001:db8::53\nsearch example.net\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := SystemServers(p)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"192.0.2.53:53", "[2001:db8::53]:53"}; !reflect.DeepEqual(got, want) {
		t.Errorf("SystemServers = %v, want %v", got, want)
	}
	if _, err := SystemServers(filepath.Join(dir, "missing")); err == nil || !strings.Contains(err.Error(), "--resolver") {
		t.Errorf("missing file error = %v", err)
	}
}
