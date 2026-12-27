package dnsbl

import (
	"net/netip"
	"sort"
	"strings"
)

// Status is the outcome of checking one target against one list.
type Status string

// Possible statuses.
const (
	// StatusClean means the list answered and the target is not listed
	// (NXDOMAIN, an empty answer, or only informational codes).
	StatusClean Status = "clean"
	// StatusListed means the target is listed.
	StatusListed Status = "listed"
	// StatusRefused means the list refused to answer this resolver, e.g.
	// Spamhaus' 127.255.255.254 for queries through public resolvers. It
	// says nothing about whether the target is listed.
	StatusRefused Status = "refused"
	// StatusError means the query failed (timeout, SERVFAIL, an answer
	// outside 127.0.0.0/8, ...).
	StatusError Status = "error"
	// StatusSkipped means the target cannot be checked against this list.
	StatusSkipped Status = "skipped"
)

// Code is one decoded return code.
type Code struct {
	Value   string `json:"value"`
	Meaning string `json:"meaning"`
}

// UnknownCodeMeaning is used for 127.0.0.0/8 answers the catalogue does not
// describe. They are still treated as listings.
const UnknownCodeMeaning = "listed (return code not described in the catalogue)"

// Decode classifies the A records a list returned for a query.
func (l *List) Decode(answers []netip.Addr) (Status, []Code) {
	if len(answers) == 0 {
		return StatusClean, nil
	}
	sorted := append([]netip.Addr(nil), answers...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Less(sorted[j]) })

	var listed, refused, info, bogus []Code
	for i, a := range sorted {
		if i > 0 && a == sorted[i-1] {
			continue
		}
		a = a.Unmap()
		v := a.String()
		if !a.Is4() || a.As4()[0] != 127 {
			bogus = append(bogus, Code{v, "unexpected answer outside 127.0.0.0/8: the zone may be retired, wildcarded or hijacked"})
			continue
		}
		if m, ok := l.Refused[v]; ok {
			refused = append(refused, Code{v, m})
			continue
		}
		if m, ok := GlobalRefused[v]; ok {
			refused = append(refused, Code{v, m})
			continue
		}
		if m, ok := l.Info[v]; ok {
			info = append(info, Code{v, m})
			continue
		}
		listed = append(listed, Code{v, l.meaning(a)})
	}
	switch {
	case len(bogus) > 0:
		return StatusError, bogus
	case len(refused) > 0:
		return StatusRefused, refused
	case len(listed) > 0:
		return StatusListed, listed
	default:
		return StatusClean, info
	}
}

func (l *List) meaning(a netip.Addr) string {
	if m, ok := l.Codes[a.String()]; ok {
		return m
	}
	b := a.As4()
	if len(l.bits) > 0 && b[1] == 0 && b[2] == 0 {
		var parts []string
		for _, bm := range l.bits {
			if b[3]&bm.mask == bm.mask {
				parts = append(parts, bm.meaning)
			}
		}
		if len(parts) > 0 {
			return strings.Join(parts, "; ")
		}
	}
	return UnknownCodeMeaning
}
