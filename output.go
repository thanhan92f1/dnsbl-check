package dnsbl

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

// Report is the JSON document written by WriteJSON.
type Report struct {
	Tool      string    `json:"tool"`
	Version   string    `json:"version"`
	CheckedAt time.Time `json:"checked_at"`
	Summary   Summary   `json:"summary"`
	Results   []Result  `json:"results"`
}

// WriteJSON writes results as an indented JSON report.
func WriteJSON(w io.Writer, version string, checkedAt time.Time, rs []Result) error {
	if rs == nil {
		rs = []Result{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(Report{
		Tool:      "dnsbl-check",
		Version:   version,
		CheckedAt: checkedAt.UTC(),
		Summary:   Summarize(rs),
		Results:   rs,
	})
}

// WriteText writes a table of results followed by a summary line. Unless
// verbose is set, clean and skipped results are left out of the table.
func WriteText(w io.Writer, rs []Result, verbose bool) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	rows := 0
	for _, r := range rs {
		if !verbose && (r.Status == StatusClean || r.Status == StatusSkipped) {
			continue
		}
		if rows == 0 {
			fmt.Fprintln(tw, "TARGET\tLIST\tSTATUS\tCODE\tDETAIL")
		}
		rows++
		code := "-"
		if len(r.Codes) > 0 {
			code = codeValues(r.Codes)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.Target, r.List, r.Status, code, detail(r))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	s := Summarize(rs)
	if rows > 0 {
		fmt.Fprintln(w)
	}
	_, err := fmt.Fprintf(w, "%d target(s) x %d list(s): %d listed, %d clean, %d refused, %d error(s), %d skipped\n",
		s.Targets, s.Lists, s.Listed, s.Clean, s.Refused, s.Errors, s.Skipped)
	return err
}

func detail(r Result) string {
	var parts []string
	for _, c := range r.Codes {
		parts = append(parts, c.Meaning)
	}
	if len(parts) == 0 && r.Error != "" {
		parts = append(parts, r.Error)
	}
	for _, t := range r.TXT {
		parts = append(parts, "txt: "+oneLine(t))
	}
	if r.DelistURL != "" {
		parts = append(parts, "delist: "+r.DelistURL)
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, " | ")
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// Nagios plugin exit codes.
const (
	NagiosOK       = 0
	NagiosWarning  = 1
	NagiosCritical = 2
	NagiosUnknown  = 3
)

// NagiosOptions controls how results map to a plugin state.
type NagiosOptions struct {
	// Warning and Critical are listing counts (default 1 and 1).
	Warning, Critical int
	// IgnoreErrors keeps refused/failed queries from raising WARNING.
	IgnoreErrors bool
}

// Nagios turns results into a Nagios/Icinga plugin exit code and output:
// a status line with performance data followed by one line per problem.
//
// CRITICAL when listings >= Critical, WARNING when listings >= Warning or
// (unless IgnoreErrors) when some queries were refused or failed, UNKNOWN
// when no query got a usable answer, OK otherwise.
func Nagios(rs []Result, o NagiosOptions) (int, string) {
	if o.Warning <= 0 {
		o.Warning = 1
	}
	if o.Critical <= 0 {
		o.Critical = 1
	}
	s := Summarize(rs)
	failed := s.Refused + s.Errors
	code, state := NagiosOK, "OK"
	switch {
	case s.Listed >= o.Critical:
		code, state = NagiosCritical, "CRITICAL"
	case s.Listed >= o.Warning:
		code, state = NagiosWarning, "WARNING"
	case s.Queries == 0 || (failed == s.Queries && failed > 0):
		code, state = NagiosUnknown, "UNKNOWN"
	case failed > 0 && !o.IgnoreErrors:
		code, state = NagiosWarning, "WARNING"
	}

	var msg string
	switch {
	case s.Queries == 0:
		msg = "nothing to check (every target/list pair was skipped)"
	case s.Listed > 0:
		var items []string
		for _, r := range rs {
			if r.Status == StatusListed {
				items = append(items, fmt.Sprintf("%s on %s (%s)", r.Target, r.List, codeValues(r.Codes)))
			}
		}
		if len(items) > 5 {
			items = append(items[:5], fmt.Sprintf("and %d more", len(items)-5))
		}
		msg = fmt.Sprintf("%d listing(s): %s", s.Listed, strings.Join(items, ", "))
	case failed > 0:
		msg = fmt.Sprintf("no listings, but %d of %d queries were refused or failed", failed, s.Queries)
	default:
		msg = fmt.Sprintf("%d target(s) not listed on %d list(s)", s.Targets, s.Lists)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "DNSBL %s - %s | listed=%d;%d;%d;0 refused=%d errors=%d queries=%d\n",
		state, msg, s.Listed, o.Warning, o.Critical, s.Refused, s.Errors, s.Queries)
	for _, r := range rs {
		if r.Status == StatusListed || r.Status == StatusRefused || r.Status == StatusError {
			fmt.Fprintf(&b, "%s %s %s: %s\n", r.Target, r.List, r.Status, detail(r))
		}
	}
	return code, b.String()
}

// WritePrometheus writes results in the Prometheus text exposition format,
// suitable for the node_exporter textfile collector.
func WritePrometheus(w io.Writer, rs []Result, elapsed time.Duration, now time.Time) error {
	var b strings.Builder
	b.WriteString("# HELP dnsbl_listed Whether the target is listed (1) or not (0); only present when the list answered.\n")
	b.WriteString("# TYPE dnsbl_listed gauge\n")
	for _, r := range rs {
		switch r.Status {
		case StatusListed:
			fmt.Fprintf(&b, "dnsbl_listed{%s} 1\n", labels(r))
		case StatusClean:
			fmt.Fprintf(&b, "dnsbl_listed{%s} 0\n", labels(r))
		}
	}
	b.WriteString("# HELP dnsbl_query_ok Whether the list gave a usable answer (0 means refused or failed).\n")
	b.WriteString("# TYPE dnsbl_query_ok gauge\n")
	for _, r := range rs {
		if r.Status == StatusSkipped {
			continue
		}
		ok := 0
		if r.Status == StatusListed || r.Status == StatusClean {
			ok = 1
		}
		fmt.Fprintf(&b, "dnsbl_query_ok{%s,status=%q} %d\n", labels(r), string(r.Status), ok)
	}
	s := Summarize(rs)
	counts := []struct {
		status string
		n      int
	}{
		{"clean", s.Clean}, {"error", s.Errors}, {"listed", s.Listed}, {"refused", s.Refused}, {"skipped", s.Skipped},
	}
	b.WriteString("# HELP dnsbl_results Number of target/list results by status.\n")
	b.WriteString("# TYPE dnsbl_results gauge\n")
	for _, c := range counts {
		fmt.Fprintf(&b, "dnsbl_results{status=%q} %d\n", c.status, c.n)
	}
	b.WriteString("# HELP dnsbl_check_duration_seconds Wall-clock time of the last run.\n")
	b.WriteString("# TYPE dnsbl_check_duration_seconds gauge\n")
	fmt.Fprintf(&b, "dnsbl_check_duration_seconds %s\n", strconv.FormatFloat(elapsed.Seconds(), 'f', 3, 64))
	b.WriteString("# HELP dnsbl_last_run_timestamp_seconds Unix time the last run finished.\n")
	b.WriteString("# TYPE dnsbl_last_run_timestamp_seconds gauge\n")
	fmt.Fprintf(&b, "dnsbl_last_run_timestamp_seconds %d\n", now.Unix())
	_, err := io.WriteString(w, b.String())
	return err
}

func labels(r Result) string {
	return fmt.Sprintf(`target="%s",list="%s",zone="%s"`, escapeLabel(r.Target), escapeLabel(r.List), escapeLabel(r.Zone))
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func escapeLabel(s string) string { return labelEscaper.Replace(s) }

// WriteFileAtomic writes data produced by fn to path via a temporary file
// in the same directory and a rename, so that readers such as the
// node_exporter textfile collector never see a partial file.
func WriteFileAtomic(path string, fn func(io.Writer) error) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := fn(f); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
