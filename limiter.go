package dnsbl

import (
	"context"
	"sync"
	"time"
)

// limiter spaces events evenly at a fixed rate. A nil *limiter does not
// limit anything.
type limiter struct {
	mu       sync.Mutex
	interval time.Duration
	next     time.Time
	now      func() time.Time
}

func newLimiter(qps float64) *limiter {
	if qps <= 0 {
		return nil
	}
	return &limiter{interval: time.Duration(float64(time.Second) / qps), now: time.Now}
}

// reserve books the next slot and returns how long to wait for it.
func (l *limiter) reserve() time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if l.next.Before(now) {
		l.next = now
	}
	d := l.next.Sub(now)
	l.next = l.next.Add(l.interval)
	return d
}

// Wait blocks until the caller may send the next query.
func (l *limiter) Wait(ctx context.Context) error {
	if l == nil {
		return ctx.Err()
	}
	d := l.reserve()
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
