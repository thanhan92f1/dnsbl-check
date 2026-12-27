package dnsbl

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Defaults used when the corresponding Checker field is zero.
const (
	DefaultConcurrency = 8
	DefaultTimeout     = 5 * time.Second
)

// Checker looks targets up in blocklists.
type Checker struct {
	// Resolver answers the queries. It should be a recursive resolver you
	// operate yourself: many lists refuse large public resolvers.
	Resolver Resolver
	// Concurrency is the number of queries in flight (default 8).
	Concurrency int
	// QPS caps the total query rate, including TXT lookups. Zero means
	// unlimited.
	QPS float64
	// Timeout applies to each query unless the list sets its own.
	Timeout time.Duration
	// FetchTXT fetches the TXT record of listings, which usually carries a
	// human readable reason and a removal link.
	FetchTXT bool
}

// Result is the outcome of one target/list pair.
type Result struct {
	Target    string        `json:"target"`
	Kind      string        `json:"kind"`
	List      string        `json:"list"`
	Zone      string        `json:"zone"`
	Query     string        `json:"query,omitempty"`
	Status    Status        `json:"status"`
	Codes     []Code        `json:"codes,omitempty"`
	TXT       []string      `json:"txt,omitempty"`
	DelistURL string        `json:"delist_url,omitempty"`
	Error     string        `json:"error,omitempty"`
	Duration  time.Duration `json:"-"`
}

// Check looks every target up in every list. Results are ordered by target,
// then by list, in the order given.
func (c *Checker) Check(ctx context.Context, targets []Target, lists []List) []Result {
	type job struct {
		t Target
		l *List
	}
	jobs := make([]job, 0, len(targets)*len(lists))
	for _, t := range targets {
		for i := range lists {
			jobs = append(jobs, job{t, &lists[i]})
		}
	}
	results := make([]Result, len(jobs))
	lim := newLimiter(c.QPS)
	workers := c.Concurrency
	if workers <= 0 {
		workers = DefaultConcurrency
	}
	workers = min(workers, len(jobs))

	next := make(chan int)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				results[i] = c.checkOne(ctx, lim, jobs[i].t, jobs[i].l, c.FetchTXT)
			}
		}()
	}
	for i := range jobs {
		next <- i
	}
	close(next)
	wg.Wait()
	return results
}

func (c *Checker) checkOne(ctx context.Context, lim *limiter, t Target, l *List, fetchTXT bool) (r Result) {
	r = Result{Target: t.Value, Kind: t.Kind(), List: l.Name, Zone: l.Zone}
	name, err := QueryName(t, l)
	if err != nil {
		r.Status = StatusError
		if errors.Is(err, ErrSkip) {
			r.Status = StatusSkipped
		}
		r.Error = err.Error()
		return r
	}
	r.Query = name
	start := time.Now()
	defer func() { r.Duration = time.Since(start) }()

	resp, err := c.query(ctx, lim, l, name, dns.TypeA)
	if err != nil {
		r.Status, r.Error = StatusError, err.Error()
		return r
	}
	switch resp.Rcode {
	case dns.RcodeNameError:
		r.Status = StatusClean
		return r
	case dns.RcodeSuccess:
	case dns.RcodeRefused:
		r.Status, r.Error = StatusRefused, "the resolver or list answered REFUSED"
		return r
	default:
		r.Status, r.Error = StatusError, "resolver answered "+dns.RcodeToString[resp.Rcode]
		return r
	}
	var addrs []netip.Addr
	for _, rr := range resp.Answer {
		if a, ok := rr.(*dns.A); ok {
			if ip, ok := netip.AddrFromSlice(a.A); ok {
				addrs = append(addrs, ip.Unmap())
			}
		}
	}
	r.Status, r.Codes = l.Decode(addrs)
	if r.Status == StatusError && len(r.Codes) > 0 {
		r.Error = r.Codes[0].Meaning
	}
	if r.Status != StatusListed {
		return r
	}
	r.DelistURL = l.DelistURL
	if fetchTXT && l.WantTXT() {
		if txt, err := c.query(ctx, lim, l, name, dns.TypeTXT); err == nil && txt.Rcode == dns.RcodeSuccess {
			for _, rr := range txt.Answer {
				if tr, ok := rr.(*dns.TXT); ok {
					if s := strings.TrimSpace(strings.Join(tr.Txt, "")); s != "" {
						r.TXT = append(r.TXT, s)
					}
				}
			}
		}
	}
	return r
}

func (c *Checker) query(ctx context.Context, lim *limiter, l *List, name string, qtype uint16) (*dns.Msg, error) {
	if c.Resolver == nil {
		return nil, errors.New("no resolver configured")
	}
	if err := lim.Wait(ctx); err != nil {
		return nil, err
	}
	timeout := l.QueryTimeout()
	if timeout <= 0 {
		timeout = c.Timeout
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	qctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.RecursionDesired = true
	resp, err := c.Resolver.Exchange(qctx, m)
	if err != nil {
		if ctx.Err() == nil && errors.Is(qctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("timeout after %s", timeout)
		}
		return nil, fmt.Errorf("query failed: %w", err)
	}
	if resp == nil {
		return nil, errors.New("query failed: empty response")
	}
	return resp, nil
}

// Summary counts results by status.
type Summary struct {
	Targets       int `json:"targets"`
	Lists         int `json:"lists"`
	Queries       int `json:"queries"`
	Clean         int `json:"clean"`
	Listed        int `json:"listed"`
	Refused       int `json:"refused"`
	Errors        int `json:"errors"`
	Skipped       int `json:"skipped"`
	ListedTargets int `json:"listed_targets"`
}

// Summarize counts results by status.
func Summarize(rs []Result) Summary {
	var s Summary
	targets, lists, listedTargets := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, r := range rs {
		targets[r.Target] = true
		lists[r.List] = true
		if r.Status != StatusSkipped {
			s.Queries++
		}
		switch r.Status {
		case StatusClean:
			s.Clean++
		case StatusListed:
			s.Listed++
			listedTargets[r.Target] = true
		case StatusRefused:
			s.Refused++
		case StatusError:
			s.Errors++
		case StatusSkipped:
			s.Skipped++
		}
	}
	s.Targets, s.Lists, s.ListedTargets = len(targets), len(lists), len(listedTargets)
	return s
}

// SelfTestResult reports whether a list answers its RFC 5782 test points.
type SelfTestResult struct {
	List   string `json:"list"`
	Zone   string `json:"zone"`
	OK     bool   `json:"ok"`
	Status Status `json:"status"`
	Detail string `json:"detail"`
}

// SelfTest queries each list's test points (RFC 5782 section 5): the
// positive test target (127.0.0.2 for IP lists, "test" for domain lists,
// or the list's test_target) must be listed and the negative one
// (127.0.0.1 or "invalid") must not. This finds dead or retired lists and
// resolvers that a list refuses to answer.
func (c *Checker) SelfTest(ctx context.Context, lists []List) []SelfTestResult {
	out := make([]SelfTestResult, len(lists))
	lim := newLimiter(c.QPS)
	sem := make(chan struct{}, max(c.Concurrency, 1))
	var wg sync.WaitGroup
	for i := range lists {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			out[i] = c.selfTestOne(ctx, lim, &lists[i])
		}(i)
	}
	wg.Wait()
	return out
}

func (c *Checker) selfTestOne(ctx context.Context, lim *limiter, l *List) SelfTestResult {
	res := SelfTestResult{List: l.Name, Zone: l.Zone}
	pos, neg := "127.0.0.2", "127.0.0.1"
	if l.Type == TypeDomain {
		pos, neg = "test", "invalid"
	}
	if l.TestTarget != "" {
		pos = l.TestTarget
	}
	pt, err := ParseTarget(pos)
	if err != nil {
		res.Status, res.Detail = StatusError, err.Error()
		return res
	}
	nt, _ := ParseTarget(neg)
	p := c.checkOne(ctx, lim, pt, l, false)
	switch p.Status {
	case StatusListed:
	case StatusRefused:
		res.Status, res.Detail = StatusRefused, describe(p)
		return res
	case StatusError:
		res.Status, res.Detail = StatusError, fmt.Sprintf("test point %s: %s", pos, p.Error)
		return res
	default:
		res.Status = p.Status
		res.Detail = fmt.Sprintf("test point %s is not listed: the list may be retired, require registration, or ignore this resolver", pos)
		return res
	}
	n := c.checkOne(ctx, lim, nt, l, false)
	switch n.Status {
	case StatusClean:
		res.OK, res.Status = true, StatusClean
		res.Detail = fmt.Sprintf("%s listed (%s), %s not listed", pos, codeValues(p.Codes), neg)
	case StatusRefused:
		res.Status, res.Detail = StatusRefused, describe(n)
	case StatusListed:
		res.Status = StatusListed
		res.Detail = fmt.Sprintf("negative test point %s is listed: the zone may be listing everything (retired list?)", neg)
	default:
		res.Status, res.Detail = n.Status, fmt.Sprintf("test point %s: %s", neg, n.Error)
	}
	return res
}

func codeValues(cs []Code) string {
	v := make([]string, len(cs))
	for i, c := range cs {
		v[i] = c.Value
	}
	return strings.Join(v, ",")
}

func describe(r Result) string {
	if len(r.Codes) > 0 {
		parts := make([]string, len(r.Codes))
		for i, c := range r.Codes {
			parts[i] = c.Value + " " + c.Meaning
		}
		return strings.Join(parts, "; ")
	}
	return r.Error
}
