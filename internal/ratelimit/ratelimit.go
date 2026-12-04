// Package ratelimit is an in-memory sliding-window rate limiter. It suits a
// single API instance; limits reset when the process restarts, which is
// acceptable because Cloudflare's WAF rules are the outer layer.
package ratelimit

import (
	"sync"
	"time"
)

// Limiter allows at most Max events per key in any Window.
type Limiter struct {
	Max    int
	Window time.Duration
	now    func() time.Time

	maxKeys int

	mu     sync.Mutex
	events map[string][]time.Time
	calls  int
}

// DefaultMaxKeys is how many distinct keys a Limiter tracks by default.
const DefaultMaxKeys = 100_000

func New(max int, window time.Duration) *Limiter {
	return &Limiter{Max: max, Window: window, now: time.Now, maxKeys: DefaultMaxKeys, events: map[string][]time.Time{}}
}

// WithMaxKeys caps the number of distinct keys tracked. When a new key
// arrives at the cap, expired keys are dropped first; if the table is still
// full, an arbitrary other key is evicted to make room. That bounds memory
// whatever keys callers send, at the price that an attacker who floods
// distinct keys can make the limiter forget some real ones.
func (l *Limiter) WithMaxKeys(n int) *Limiter {
	l.maxKeys = n
	return l
}

// Len returns the number of keys currently tracked.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.events)
}

// add appends an event for key, making room first if key is new and the
// table is full.
func (l *Limiter) add(key string, recent []time.Time, now time.Time) {
	if _, ok := l.events[key]; !ok && l.maxKeys > 0 && len(l.events) >= l.maxKeys {
		for k := range l.events {
			l.prune(k, now)
		}
		for k := range l.events {
			if len(l.events) < l.maxKeys {
				break
			}
			delete(l.events, k)
		}
	}
	l.events[key] = append(recent, now)
}

// WithClock replaces the clock, for tests.
func (l *Limiter) WithClock(now func() time.Time) *Limiter {
	l.now = now
	return l
}

// Allow records an event for key and reports whether it's within the limit.
// Refused events aren't recorded, so a client that backs off recovers.
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	recent := l.prune(key, now)
	if len(recent) >= l.Max {
		return false
	}
	l.add(key, recent, now)
	l.sweep(now)
	return true
}

// Check names one limiter and the key to charge on it.
type Check struct {
	Limiter *Limiter
	Key     string
}

// AllowAll records an event on every check's limiter and reports true, or
// records nothing and reports false if any limiter is at its limit. The
// check and the recording happen under all the limiters' locks together, so
// concurrent callers can't overshoot any limit.
//
// Locks are taken in argument order: callers must pass limiters in a
// consistent order, and the same limiter must not appear twice.
func AllowAll(checks ...Check) bool {
	for _, c := range checks {
		c.Limiter.mu.Lock()
		defer c.Limiter.mu.Unlock()
	}
	nows := make([]time.Time, len(checks))
	for i, c := range checks {
		nows[i] = c.Limiter.now()
		if len(c.Limiter.prune(c.Key, nows[i])) >= c.Limiter.Max {
			return false
		}
	}
	for i, c := range checks {
		c.Limiter.add(c.Key, c.Limiter.events[c.Key], nows[i])
		c.Limiter.sweep(nows[i])
	}
	return true
}

// Exceeded reports whether key is already at its limit, without recording
// anything. Used to refuse early before doing work.
func (l *Limiter) Exceeded(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.prune(key, l.now())) >= l.Max
}

// Record notes an event for key without checking the limit, e.g. a failed
// guess that should count towards a lockout.
func (l *Limiter) Record(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.add(key, l.prune(key, now), now)
	l.sweep(now)
}

func (l *Limiter) prune(key string, now time.Time) []time.Time {
	ev := l.events[key]
	cut := 0
	for cut < len(ev) && now.Sub(ev[cut]) >= l.Window {
		cut++
	}
	ev = ev[cut:]
	if len(ev) == 0 {
		delete(l.events, key)
		return nil
	}
	l.events[key] = ev
	return ev
}

// sweep drops idle keys every so often so memory stays bounded.
func (l *Limiter) sweep(now time.Time) {
	l.calls++
	if l.calls%1024 != 0 {
		return
	}
	for k := range l.events {
		l.prune(k, now)
	}
}
