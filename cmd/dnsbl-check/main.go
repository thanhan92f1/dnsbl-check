// Command dnsbl-check looks IP addresses, CIDR ranges and domain names up
// in DNS-based blocklists.
//
// Usage:
//
//	dnsbl-check [flags] TARGET...
//
// Exit status (text and json formats): 0 nothing listed, 1 at least one
// listing, 2 no listing but some queries were refused or failed, 3 usage or
// runtime error. In nagios format the standard plugin codes are used.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"text/tabwriter"
	"time"

	dnsbl "github.com/thanhan92f1/dnsbl-check"
)

var version = "dev"

// Exit codes for the text and json formats.
const (
	exitClean   = 0
	exitListed  = 1
	exitPartial = 2
	exitUsage   = 3
)

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*s = append(*s, p)
		}
	}
	return nil
}

type config struct {
	format       string
	resolvers    stringList
	network      string
	lists        stringList
	allLists     bool
	catalogue    string
	replaceCat   bool
	files        stringList
	maxHosts     int
	concurrency  int
	qps          float64
	timeout      time.Duration
	noTXT        bool
	verbose      bool
	warning      int
	critical     int
	ignoreErrors bool
	promFile     string
	showLists    bool
	dumpCat      bool
	selfTest     bool
	showVersion  bool
	targets      []string
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func parseFlags(args []string, stderr io.Writer) (*config, error) {
	cfg := &config{}
	fs := flag.NewFlagSet("dnsbl-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfg.format, "format", "text", "output format: text, json, nagios or prometheus")
	fs.Var(&cfg.resolvers, "resolver", "recursive resolver `host[:port]` to query (repeatable or comma-separated; default: /etc/resolv.conf)")
	fs.StringVar(&cfg.network, "net", "udp", "transport to the resolver: udp or tcp")
	fs.Var(&cfg.lists, "list", "check only these lists by `name` (repeatable or comma-separated; see --show-lists)")
	fs.BoolVar(&cfg.allLists, "all", false, "check every list in the catalogue, not only the default ones")
	fs.StringVar(&cfg.catalogue, "catalogue", "", "JSON catalogue `file` merged over the built-in one (same name replaces, \"disabled\": true removes)")
	fs.BoolVar(&cfg.replaceCat, "replace-catalogue", false, "use --catalogue instead of the built-in catalogue rather than merging")
	fs.Var(&cfg.files, "file", "read targets from `file`, one per line, # starts a comment (- for stdin; repeatable)")
	fs.IntVar(&cfg.maxHosts, "max-hosts", dnsbl.DefaultMaxHosts, "refuse CIDR ranges with more than this many addresses")
	fs.IntVar(&cfg.concurrency, "concurrency", dnsbl.DefaultConcurrency, "number of queries in flight")
	fs.Float64Var(&cfg.qps, "qps", 20, "maximum queries per second, TXT lookups included (0 = unlimited)")
	fs.DurationVar(&cfg.timeout, "timeout", dnsbl.DefaultTimeout, "per-query timeout (lists may override it in the catalogue)")
	fs.BoolVar(&cfg.noTXT, "no-txt", false, "do not fetch TXT reasons for listings")
	fs.BoolVar(&cfg.verbose, "verbose", false, "text format: also show clean and skipped results")
	fs.IntVar(&cfg.warning, "warning", 1, "nagios: WARNING when at least this many listings")
	fs.IntVar(&cfg.critical, "critical", 1, "nagios: CRITICAL when at least this many listings")
	fs.BoolVar(&cfg.ignoreErrors, "ignore-errors", false, "nagios: do not raise WARNING for refused or failed queries")
	fs.StringVar(&cfg.promFile, "prom-file", "", "prometheus: write atomically to `file` instead of stdout")
	fs.BoolVar(&cfg.showLists, "show-lists", false, "print the catalogue as a table and exit")
	fs.BoolVar(&cfg.dumpCat, "dump-catalogue", false, "print the effective catalogue as JSON and exit")
	fs.BoolVar(&cfg.selfTest, "self-test", false, "query each selected list's RFC 5782 test points and exit")
	fs.BoolVar(&cfg.showVersion, "version", false, "print the version and exit")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: dnsbl-check [flags] TARGET...\n\n")
		fmt.Fprintf(stderr, "TARGET is an IPv4/IPv6 address, a CIDR range or a domain name.\n\nFlags:\n")
		fs.PrintDefaults()
	}
	// Allow flags after targets: keep parsing after each positional argument.
	rest := args
	for {
		if err := fs.Parse(rest); err != nil {
			return nil, err
		}
		rest = fs.Args()
		if len(rest) == 0 {
			break
		}
		cfg.targets = append(cfg.targets, rest[0])
		rest = rest[1:]
	}
	switch cfg.format {
	case "text", "json", "nagios", "prometheus":
	default:
		return nil, fmt.Errorf("unknown --format %q", cfg.format)
	}
	if cfg.warning > cfg.critical {
		return nil, errors.New("--warning must not be greater than --critical")
	}
	if cfg.promFile != "" && cfg.format != "prometheus" {
		return nil, errors.New("--prom-file requires --format prometheus")
	}
	if cfg.replaceCat && cfg.catalogue == "" {
		return nil, errors.New("--replace-catalogue requires --catalogue")
	}
	if cfg.qps < 0 || cfg.concurrency < 1 || cfg.timeout <= 0 {
		return nil, errors.New("--qps must be >= 0, --concurrency >= 1 and --timeout > 0")
	}
	return cfg, nil
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	cfg, err := parseFlags(args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return exitClean
	}
	if err != nil {
		fmt.Fprintln(stderr, "dnsbl-check:", err)
		return failCode(cfg)
	}
	if cfg.showVersion {
		fmt.Fprintln(stdout, "dnsbl-check", version)
		return exitClean
	}
	code, err := execute(ctx, cfg, stdin, stdout)
	if err != nil {
		if cfg.format == "nagios" {
			fmt.Fprintln(stdout, "DNSBL UNKNOWN -", err)
		} else {
			fmt.Fprintln(stderr, "dnsbl-check:", err)
		}
		return failCode(cfg)
	}
	return code
}

func failCode(cfg *config) int {
	if cfg != nil && cfg.format == "nagios" {
		return dnsbl.NagiosUnknown
	}
	return exitUsage
}

func loadCatalogue(cfg *config) (*dnsbl.Catalogue, error) {
	cat := dnsbl.Builtin()
	if cfg.catalogue == "" {
		return cat, nil
	}
	f, err := os.Open(cfg.catalogue)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	user, err := dnsbl.DecodeCatalogue(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", cfg.catalogue, err)
	}
	if cfg.replaceCat {
		return (&dnsbl.Catalogue{}).Merge(user), nil
	}
	return cat.Merge(user), nil
}

func execute(ctx context.Context, cfg *config, stdin io.Reader, stdout io.Writer) (int, error) {
	cat, err := loadCatalogue(cfg)
	if err != nil {
		return 0, err
	}
	if cfg.dumpCat {
		return exitClean, dumpCatalogue(stdout, cat)
	}
	if cfg.showLists {
		return exitClean, showLists(stdout, cat)
	}
	lists, err := cat.Select(cfg.lists, cfg.allLists)
	if err != nil {
		return 0, err
	}
	resolver, err := dnsbl.NewResolver(cfg.resolvers, cfg.network)
	if err != nil {
		return 0, err
	}
	checker := &dnsbl.Checker{
		Resolver:    resolver,
		Concurrency: cfg.concurrency,
		QPS:         cfg.qps,
		Timeout:     cfg.timeout,
		FetchTXT:    !cfg.noTXT,
	}
	if cfg.selfTest {
		return selfTest(ctx, stdout, checker, lists)
	}

	raw := append([]string(nil), cfg.targets...)
	for _, name := range cfg.files {
		lines, err := readTargets(name, stdin)
		if err != nil {
			return 0, err
		}
		raw = append(raw, lines...)
	}
	if len(raw) == 0 {
		return 0, errors.New("no targets given (see --help)")
	}
	targets, err := dnsbl.ParseTargets(raw, cfg.maxHosts)
	if err != nil {
		return 0, err
	}

	start := time.Now()
	results := checker.Check(ctx, targets, lists)
	elapsed := time.Since(start)
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	switch cfg.format {
	case "nagios":
		code, out := dnsbl.Nagios(results, dnsbl.NagiosOptions{
			Warning: cfg.warning, Critical: cfg.critical, IgnoreErrors: cfg.ignoreErrors,
		})
		_, err := io.WriteString(stdout, out)
		return code, err
	case "json":
		err = dnsbl.WriteJSON(stdout, version, time.Now(), results)
	case "prometheus":
		write := func(w io.Writer) error { return dnsbl.WritePrometheus(w, results, elapsed, time.Now()) }
		if cfg.promFile != "" {
			err = dnsbl.WriteFileAtomic(cfg.promFile, write)
		} else {
			err = write(stdout)
		}
	default:
		err = dnsbl.WriteText(stdout, results, cfg.verbose)
	}
	if err != nil {
		return 0, err
	}
	s := dnsbl.Summarize(results)
	switch {
	case s.Listed > 0:
		return exitListed, nil
	case s.Refused+s.Errors > 0:
		return exitPartial, nil
	default:
		return exitClean, nil
	}
}

func readTargets(name string, stdin io.Reader) ([]string, error) {
	var r io.Reader = stdin
	if name != "-" {
		f, err := os.Open(name)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	var out []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		out = append(out, strings.Fields(line)...)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	return out, nil
}

func showLists(w io.Writer, cat *dnsbl.Catalogue) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tZONE\tTYPE\tIPV6\tDEFAULT\tDELIST")
	for _, l := range cat.Lists {
		delist := l.DelistURL
		if delist == "" {
			delist = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", l.Name, l.Zone, l.Type, yesNo(l.IPv6), yesNo(l.Default), delist)
	}
	return tw.Flush()
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func dumpCatalogue(w io.Writer, cat *dnsbl.Catalogue) error {
	b, err := cat.MarshalIndent()
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

func selfTest(ctx context.Context, w io.Writer, c *dnsbl.Checker, lists []dnsbl.List) (int, error) {
	results := c.SelfTest(ctx, lists)
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "LIST\tZONE\tRESULT\tDETAIL")
	failed := 0
	for _, r := range results {
		res := "ok"
		if !r.OK {
			res = "FAIL (" + string(r.Status) + ")"
			failed++
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.List, r.Zone, res, r.Detail)
	}
	if err := tw.Flush(); err != nil {
		return 0, err
	}
	if failed > 0 {
		return exitPartial, nil
	}
	return exitClean, nil
}
