package dnsbl

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Resolver sends a DNS query and returns the response.
type Resolver interface {
	Exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, error)
}

// DNSResolver sends queries to one or more recursive resolvers, trying
// them in order until one answers. Truncated UDP answers are retried over
// TCP.
type DNSResolver struct {
	// Servers are host:port addresses.
	Servers []string
	// Net is "udp" (the default) or "tcp".
	Net string
}

// NewResolver returns a resolver for the given servers. A server without a
// port gets port 53. With no servers the system resolvers from
// /etc/resolv.conf are used.
func NewResolver(servers []string, network string) (*DNSResolver, error) {
	switch network {
	case "", "udp":
		network = "udp"
	case "tcp":
	default:
		return nil, fmt.Errorf("network must be udp or tcp, got %q", network)
	}
	if len(servers) == 0 {
		sys, err := SystemServers("/etc/resolv.conf")
		if err != nil {
			return nil, err
		}
		servers = sys
	}
	out := make([]string, 0, len(servers))
	for _, s := range servers {
		hp, err := normaliseServer(s)
		if err != nil {
			return nil, err
		}
		out = append(out, hp)
	}
	return &DNSResolver{Servers: out, Net: network}, nil
}

func normaliseServer(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("empty resolver address")
	}
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return netip.AddrPortFrom(a, 53).String(), nil
	}
	if host, port, err := net.SplitHostPort(s); err == nil {
		if host == "" || port == "" {
			return "", fmt.Errorf("invalid resolver address %q", s)
		}
		return s, nil
	}
	if strings.Contains(s, ":") {
		return "", fmt.Errorf("invalid resolver address %q (use [v6addr]:port)", s)
	}
	return net.JoinHostPort(s, "53"), nil
}

// SystemServers reads nameserver entries from a resolv.conf style file.
func SystemServers(path string) ([]string, error) {
	cfg, err := dns.ClientConfigFromFile(path)
	if err != nil {
		return nil, fmt.Errorf("no resolver given and %s is unusable (%w); pass --resolver", path, err)
	}
	if len(cfg.Servers) == 0 {
		return nil, fmt.Errorf("no nameserver in %s; pass --resolver", path)
	}
	out := make([]string, 0, len(cfg.Servers))
	for _, s := range cfg.Servers {
		out = append(out, net.JoinHostPort(s, cfg.Port))
	}
	return out, nil
}

// Exchange implements Resolver.
func (r *DNSResolver) Exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	if len(r.Servers) == 0 {
		return nil, errors.New("no resolver configured")
	}
	network := r.Net
	if network == "" {
		network = "udp"
	}
	var lastErr error
	for _, server := range r.Servers {
		resp, err := exchange(ctx, network, m, server)
		if err == nil && resp.Truncated && network != "tcp" {
			resp, err = exchange(ctx, "tcp", m, server)
		}
		if err == nil {
			return resp, nil
		}
		lastErr = fmt.Errorf("%s: %w", server, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

func exchange(ctx context.Context, network string, m *dns.Msg, server string) (*dns.Msg, error) {
	c := &dns.Client{Net: network, Timeout: 5 * time.Second}
	if dl, ok := ctx.Deadline(); ok {
		if d := time.Until(dl); d > 0 {
			c.Timeout = d
		}
	}
	resp, _, err := c.ExchangeContext(ctx, m, server)
	return resp, err
}
