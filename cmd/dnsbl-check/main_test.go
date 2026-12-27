package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	dnsbl "github.com/thanhan92f1/dnsbl-check"
)

// startDNS serves a one-entry blocklist (192.0.2.2 listed on bl.test) and
// returns the server address.
func startDNS(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen on 127.0.0.1/udp: %v", err)
	}
	started := make(chan struct{})
	srv := &dns.Server{
		PacketConn:        pc,
		NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			q := r.Question[0]
			switch {
			case strings.EqualFold(q.Name, "2.2.0.192.bl.test.") && q.Qtype == dns.TypeA:
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.IPv4(127, 0, 0, 2).To4(),
				})
			case strings.EqualFold(q.Name, "2.2.0.192.bl.test."):
			default:
				m.Rcode = dns.RcodeNameError
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("DNS server did not start")
	}
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const catalogue = `{"lists": [{"name": "fake", "zone": "bl.test", "type": "ip", "default": true,
  "codes": {"127.0.0.2": "spam source"}, "delist_url": "https://bl.test/remove"}]}`

func runCLI(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(context.Background(), args, strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestRunEndToEnd(t *testing.T) {
	addr := startDNS(t)
	cat := writeFile(t, "lists.json", catalogue)
	base := []string{"--catalogue", cat, "--replace-catalogue", "--resolver", addr, "--qps", "0"}

	code, out, errOut := runCLI(t, "", append(base, "192.0.2.1", "192.0.2.2")...)
	if code != exitListed || !strings.Contains(out, "192.0.2.2") || !strings.Contains(out, "spam source") {
		t.Errorf("text: code %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}

	code, out, _ = runCLI(t, "", append(base, "192.0.2.1", "--format", "json")...)
	var rep dnsbl.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil || code != exitClean || rep.Summary.Clean != 1 {
		t.Errorf("json: code %d, err %v\n%s", code, err, out)
	}

	code, out, _ = runCLI(t, "", append(base, "--format", "nagios", "192.0.2.0/30")...)
	if code != dnsbl.NagiosCritical || !strings.HasPrefix(out, "DNSBL CRITICAL - 1 listing(s): 192.0.2.2 on fake") {
		t.Errorf("nagios: code %d\n%s", code, out)
	}

	prom := filepath.Join(t.TempDir(), "dnsbl.prom")
	code, out, errOut = runCLI(t, "192.0.2.2 # listed\n\n192.0.2.1\n", append(base, "--format", "prometheus", "--prom-file", prom, "--file", "-")...)
	data, err := os.ReadFile(prom)
	if code != exitListed || out != "" || err != nil || !strings.Contains(string(data), `dnsbl_listed{target="192.0.2.2",list="fake",zone="bl.test"} 1`) {
		t.Errorf("prometheus: code %d, err %v, stderr %s\n%s", code, err, errOut, data)
	}

	code, out, _ = runCLI(t, "", append(base, "--self-test")...)
	if code != exitPartial || !strings.Contains(out, "FAIL") {
		// bl.test does not list 127.0.0.2, so the self-test must fail.
		t.Errorf("self-test: code %d\n%s", code, out)
	}
}

func TestRunCatalogueCommands(t *testing.T) {
	code, out, _ := runCLI(t, "", "--show-lists")
	if code != exitClean || !strings.Contains(out, "spamhaus-zen") || !strings.Contains(out, "zen.spamhaus.org") {
		t.Errorf("--show-lists: %d\n%s", code, out)
	}
	override := writeFile(t, "o.json", `{"lists": [{"name": "spamcop", "disabled": true}]}`)
	code, out, _ = runCLI(t, "", "--catalogue", override, "--dump-catalogue")
	if code != exitClean || strings.Contains(out, "bl.spamcop.net") || !strings.Contains(out, "zen.spamhaus.org") {
		t.Errorf("--dump-catalogue with override: %d\n%s", code, out)
	}
	if _, err := dnsbl.DecodeCatalogue(strings.NewReader(out)); err != nil {
		t.Errorf("dumped catalogue does not parse: %v", err)
	}
	code, out, _ = runCLI(t, "", "--version")
	if code != exitClean || !strings.HasPrefix(out, "dnsbl-check ") {
		t.Errorf("--version: %d %q", code, out)
	}
}

func TestRunUsageErrors(t *testing.T) {
	bad := writeFile(t, "bad.json", `{"lists": [{"name": "x"}]}`)
	tests := []struct {
		args []string
		code int
		msg  string
	}{
		{[]string{"--format", "xml", "192.0.2.1"}, exitUsage, "unknown --format"},
		{[]string{"--warning", "3", "--critical", "2", "192.0.2.1"}, exitUsage, "--warning"},
		{[]string{"--prom-file", "x.prom", "192.0.2.1"}, exitUsage, "--prom-file requires"},
		{[]string{"--replace-catalogue", "192.0.2.1"}, exitUsage, "requires --catalogue"},
		{[]string{"--concurrency", "0", "192.0.2.1"}, exitUsage, "--concurrency"},
		{[]string{"--catalogue", bad, "192.0.2.1"}, exitUsage, "invalid zone"},
		{[]string{"--list", "nope", "192.0.2.1", "--resolver", "192.0.2.53"}, exitUsage, "unknown list"},
		{[]string{"--resolver", "192.0.2.53"}, exitUsage, "no targets"},
		{[]string{"--resolver", "192.0.2.53", "198.51.100.0/16"}, exitUsage, "safety cap"},
		{[]string{"--resolver", "192.0.2.53", "--format", "nagios", "not a target!"}, dnsbl.NagiosUnknown, ""},
		{[]string{"--no-such-flag"}, exitUsage, "not defined"},
	}
	for _, tt := range tests {
		code, out, errOut := runCLI(t, "", tt.args...)
		if code != tt.code || !strings.Contains(errOut, tt.msg) {
			t.Errorf("%v: code %d stderr %q stdout %q; want %d containing %q", tt.args, code, errOut, out, tt.code, tt.msg)
		}
	}
	// In nagios mode the error goes to stdout as an UNKNOWN status line.
	_, out, _ := runCLI(t, "", "--resolver", "192.0.2.53", "--format", "nagios", "not a target!")
	if !strings.HasPrefix(out, "DNSBL UNKNOWN - ") {
		t.Errorf("nagios error output = %q", out)
	}
	if code, _, _ := runCLI(t, "", "--help"); code != exitClean {
		t.Errorf("--help exit code %d", code)
	}
}

func TestReadTargets(t *testing.T) {
	p := writeFile(t, "targets.txt", "# hosts\n192.0.2.1 192.0.2.2\n\nexample.com # domain\n")
	got, err := readTargets(p, nil)
	if err != nil || strings.Join(got, ",") != "192.0.2.1,192.0.2.2,example.com" {
		t.Errorf("readTargets = %v, %v", got, err)
	}
	if _, err := readTargets(filepath.Join(t.TempDir(), "missing"), nil); err == nil {
		t.Error("missing file accepted")
	}
}
