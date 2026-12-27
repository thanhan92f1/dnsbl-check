package dnsbl

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sampleResults() []Result {
	return []Result{
		{Target: "192.0.2.1", Kind: "ipv4", List: "fake", Zone: "bl.test", Status: StatusClean},
		{Target: "192.0.2.2", Kind: "ipv4", List: "fake", Zone: "bl.test", Status: StatusListed,
			Codes:     []Code{{"127.0.0.2", "spam source"}},
			TXT:       []string{"Listed, see\nhttps://bl.test/x"},
			DelistURL: "https://bl.test/remove"},
		{Target: "192.0.2.4", Kind: "ipv4", List: "fake", Zone: "bl.test", Status: StatusRefused,
			Codes: []Code{{"127.255.255.254", "query refused: public resolver"}}},
		{Target: "192.0.2.5", Kind: "ipv4", List: "fake", Zone: "bl.test", Status: StatusError, Error: "timeout after 2s"},
		{Target: "example.com", Kind: "domain", List: "fake", Zone: "bl.test", Status: StatusSkipped, Error: "not applicable"},
	}
}

func TestWriteText(t *testing.T) {
	var b bytes.Buffer
	if err := WriteText(&b, sampleResults(), false); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"TARGET", "192.0.2.2", "listed", "spam source | txt: Listed, see https://bl.test/x | delist: https://bl.test/remove",
		"127.255.255.254", "timeout after 2s",
		"5 target(s) x 1 list(s)",
		"1 listed, 1 clean, 1 refused, 1 error(s), 1 skipped",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "192.0.2.1 ") || strings.Contains(out, "example.com") {
		t.Errorf("clean/skipped rows shown without verbose:\n%s", out)
	}

	b.Reset()
	if err := WriteText(&b, sampleResults(), true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "192.0.2.1") || !strings.Contains(b.String(), "example.com") {
		t.Errorf("verbose output lacks clean/skipped rows:\n%s", b.String())
	}

	b.Reset()
	if err := WriteText(&b, sampleResults()[:1], false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "TARGET") {
		t.Errorf("header printed with no rows:\n%s", b.String())
	}
}

func TestWriteJSON(t *testing.T) {
	var b bytes.Buffer
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := WriteJSON(&b, "v0.0.0-test", at, sampleResults()); err != nil {
		t.Fatal(err)
	}
	var rep Report
	if err := json.Unmarshal(b.Bytes(), &rep); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, b.String())
	}
	if rep.Tool != "dnsbl-check" || rep.Version != "v0.0.0-test" || !rep.CheckedAt.Equal(at) {
		t.Errorf("header = %+v", rep)
	}
	if rep.Summary.Listed != 1 || len(rep.Results) != 5 || rep.Results[1].Codes[0].Meaning != "spam source" {
		t.Errorf("report = %+v", rep)
	}
	b.Reset()
	if err := WriteJSON(&b, "x", at, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `"results": []`) {
		t.Errorf("empty results not encoded as []:\n%s", b.String())
	}
}

func TestNagios(t *testing.T) {
	rs := sampleResults()
	clean := []Result{rs[0]}
	listed := []Result{rs[0], rs[1]}
	partial := []Result{rs[0], rs[2]}
	allFailed := []Result{rs[2], rs[3]}
	skipped := []Result{rs[4]}
	tests := []struct {
		name   string
		rs     []Result
		opts   NagiosOptions
		code   int
		prefix string
	}{
		{"clean", clean, NagiosOptions{}, NagiosOK, "DNSBL OK - 1 target(s) not listed"},
		{"listed default", listed, NagiosOptions{}, NagiosCritical, "DNSBL CRITICAL - 1 listing(s): 192.0.2.2 on fake (127.0.0.2)"},
		{"listed warning", listed, NagiosOptions{Warning: 1, Critical: 2}, NagiosWarning, "DNSBL WARNING - 1 listing(s)"},
		{"partial", partial, NagiosOptions{}, NagiosWarning, "DNSBL WARNING - no listings, but 1 of 2"},
		{"partial ignored", partial, NagiosOptions{IgnoreErrors: true}, NagiosOK, "DNSBL OK"},
		{"all failed", allFailed, NagiosOptions{}, NagiosUnknown, "DNSBL UNKNOWN"},
		{"all failed ignored", allFailed, NagiosOptions{IgnoreErrors: true}, NagiosUnknown, "DNSBL UNKNOWN"},
		{"nothing to check", skipped, NagiosOptions{}, NagiosUnknown, "DNSBL UNKNOWN - nothing to check"},
		{"everything", rs, NagiosOptions{Warning: 1, Critical: 3}, NagiosWarning, "DNSBL WARNING - 1 listing(s)"},
	}
	for _, tt := range tests {
		code, out := Nagios(tt.rs, tt.opts)
		if code != tt.code || !strings.HasPrefix(out, tt.prefix) {
			t.Errorf("%s: %d %q, want %d %q", tt.name, code, out, tt.code, tt.prefix)
		}
	}

	_, out := Nagios(rs, NagiosOptions{Warning: 1, Critical: 3})
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if !strings.Contains(lines[0], "| listed=1;1;3;0 refused=1 errors=1 queries=4") {
		t.Errorf("perfdata missing: %q", lines[0])
	}
	if len(lines) != 4 { // status line + listed + refused + error
		t.Errorf("long output has %d lines:\n%s", len(lines), out)
	}

	var many []Result
	for i := range 8 {
		r := rs[1]
		r.Target = "192.0.2." + string(rune('a'+i))
		many = append(many, r)
	}
	if _, out := Nagios(many, NagiosOptions{}); !strings.Contains(out, "and 3 more") {
		t.Errorf("listing summary not truncated: %q", strings.SplitN(out, "\n", 2)[0])
	}
}

func TestWritePrometheus(t *testing.T) {
	rs := sampleResults()
	rs = append(rs, Result{Target: `odd"name\`, List: "fake", Zone: "bl.test", Status: StatusClean})
	var b bytes.Buffer
	now := time.Unix(1767225600, 0)
	if err := WritePrometheus(&b, rs, 1500*time.Millisecond, now); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		`dnsbl_listed{target="192.0.2.1",list="fake",zone="bl.test"} 0`,
		`dnsbl_listed{target="192.0.2.2",list="fake",zone="bl.test"} 1`,
		`dnsbl_query_ok{target="192.0.2.4",list="fake",zone="bl.test",status="refused"} 0`,
		`dnsbl_query_ok{target="192.0.2.2",list="fake",zone="bl.test",status="listed"} 1`,
		`dnsbl_listed{target="odd\"name\\",list="fake",zone="bl.test"} 0`,
		`dnsbl_results{status="listed"} 1`,
		`dnsbl_results{status="skipped"} 1`,
		"dnsbl_check_duration_seconds 1.500",
		"dnsbl_last_run_timestamp_seconds 1767225600",
		"# TYPE dnsbl_listed gauge",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("prometheus output lacks %s\n%s", want, out)
		}
	}
	for _, bad := range []string{`dnsbl_listed{target="192.0.2.4"`, `dnsbl_listed{target="192.0.2.5"`, "example.com"} {
		if strings.Contains(out, bad) {
			t.Errorf("prometheus output should not contain %q", bad)
		}
	}
}

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "dnsbl.prom")
	for _, content := range []string{"first\n", "second\n"} {
		c := content
		if err := WriteFileAtomic(p, func(w io.Writer) error {
			_, err := io.WriteString(w, c)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(p)
	if err != nil || string(got) != "second\n" {
		t.Errorf("file = %q, %v", got, err)
	}
	boom := errors.New("boom")
	if err := WriteFileAtomic(p, func(io.Writer) error { return boom }); !errors.Is(err, boom) {
		t.Errorf("error = %v, want boom", err)
	}
	if got, _ := os.ReadFile(p); string(got) != "second\n" {
		t.Errorf("failed write clobbered the file: %q", got)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("temporary files left behind: %v", entries)
	}
}
