package dnsbl

import (
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// fakeZone is an in-memory blocklist served by an in-process DNS server on
// 127.0.0.1. Names are fully qualified and lower case.
type fakeZone struct {
	a     map[string][]string
	txt   map[string]string
	rcode map[string]int
	// slowSuffix: queries for names ending in this suffix never get an
	// answer, to exercise timeouts.
	slowSuffix string

	mu      sync.Mutex
	queries []string
}

func (z *fakeZone) seen() []string {
	z.mu.Lock()
	defer z.mu.Unlock()
	return append([]string(nil), z.queries...)
}

func (z *fakeZone) serve(w dns.ResponseWriter, r *dns.Msg, done <-chan struct{}) {
	if len(r.Question) != 1 {
		return
	}
	q := r.Question[0]
	name := strings.ToLower(q.Name)
	z.mu.Lock()
	z.queries = append(z.queries, dns.TypeToString[q.Qtype]+" "+name)
	z.mu.Unlock()

	if z.slowSuffix != "" && strings.HasSuffix(name, z.slowSuffix) {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
		return
	}
	m := new(dns.Msg)
	m.SetReply(r)
	m.RecursionAvailable = true
	if rc, ok := z.rcode[name]; ok {
		m.Rcode = rc
		_ = w.WriteMsg(m)
		return
	}
	_, hasA := z.a[name]
	txt, hasTXT := z.txt[name]
	if !hasA && !hasTXT {
		m.Rcode = dns.RcodeNameError
		_ = w.WriteMsg(m)
		return
	}
	hdr := dns.RR_Header{Name: q.Name, Class: dns.ClassINET, Ttl: 60}
	switch q.Qtype {
	case dns.TypeA:
		for _, v := range z.a[name] {
			h := hdr
			h.Rrtype = dns.TypeA
			m.Answer = append(m.Answer, &dns.A{Hdr: h, A: net.ParseIP(v).To4()})
		}
	case dns.TypeTXT:
		if hasTXT {
			h := hdr
			h.Rrtype = dns.TypeTXT
			m.Answer = append(m.Answer, &dns.TXT{Hdr: h, Txt: []string{txt}})
		}
	}
	_ = w.WriteMsg(m)
}

// startServer serves z on a random UDP port and returns its address.
func startServer(t *testing.T, z *fakeZone) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen on 127.0.0.1/udp: %v", err)
	}
	done := make(chan struct{})
	started := make(chan struct{})
	srv := &dns.Server{
		PacketConn:        pc,
		Handler:           dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) { z.serve(w, r, done) }),
		NotifyStartedFunc: func() { close(started) },
	}
	go func() { _ = srv.ActivateAndServe() }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("test DNS server did not start")
	}
	t.Cleanup(func() { _ = srv.Shutdown() })
	t.Cleanup(func() { close(done) }) // runs first: release slow handlers
	return pc.LocalAddr().String()
}

const testCatalogue = `{
  "lists": [
    {
      "name": "fake",
      "zone": "bl.test",
      "type": "ip",
      "ipv6": true,
      "codes": {"127.0.0.2": "spam source", "127.0.0.4": "exploited host"},
      "delist_url": "https://bl.test/remove"
    },
    {
      "name": "fakedom",
      "zone": "dbl.test.",
      "type": "domain",
      "bits": {"2": "black", "4": "grey"},
      "refused": {"127.0.0.1": "query refused: resolver blocked"}
    },
    {
      "name": "slow",
      "zone": "slow.test",
      "type": "ip",
      "timeout": "200ms",
      "txt": false
    }
  ]
}`

func testLists(t *testing.T) []List {
	t.Helper()
	c, err := DecodeCatalogue(strings.NewReader(testCatalogue))
	if err != nil {
		t.Fatalf("test catalogue: %v", err)
	}
	return c.Lists
}

func newTestZone() *fakeZone {
	return &fakeZone{
		a: map[string][]string{
			"2.2.0.192.bl.test.": {"127.0.0.2"},
			"3.2.0.192.bl.test.": {"127.0.0.4", "127.0.0.2"},
			"4.2.0.192.bl.test.": {"127.255.255.254"},
			"6.2.0.192.bl.test.": {"198.51.100.1"},
			"7.2.0.192.bl.test.": {"127.0.0.99"},
			"2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.bl.test.": {"127.0.0.2"},
			"2.0.0.127.bl.test.":    {"127.0.0.2"},
			"example.com.dbl.test.": {"127.0.0.6"},
			"example.net.dbl.test.": {"127.0.0.1"},
			"test.dbl.test.":        {"127.0.0.2"},
			"2.0.0.127.all.test.":   {"127.0.0.2"},
			"1.0.0.127.all.test.":   {"127.0.0.2"},
		},
		txt: map[string]string{
			"2.2.0.192.bl.test.": "Listed for spam, see https://bl.test/192.0.2.2",
		},
		rcode: map[string]int{
			"5.2.0.192.bl.test.": dns.RcodeServerFailure,
			"8.2.0.192.bl.test.": dns.RcodeRefused,
		},
		slowSuffix: ".slow.test.",
	}
}
