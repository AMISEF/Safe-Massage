// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

package server

import (
	"sync"
	"time"
)

// limiter is a keyed token-bucket rate limiter: each key may burst up to
// `burst` requests and then proceeds at `rate` per second.
type limiter struct {
	mu      sync.Mutex
	rate    float64
	burst   float64
	buckets map[string]*bucket
	now     func() time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newLimiter(perSecond float64, burst int, now func() time.Time) *limiter {
	return &limiter{rate: perSecond, burst: float64(burst), buckets: make(map[string]*bucket), now: now}
}

// allow spends one token for key and reports whether one was available.
func (l *limiter) allow(key string) bool {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[key]
	if b == nil {
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// sweep forgets buckets that have been idle long enough to be full again,
// so the map does not grow with every address that ever connected.
func (l *limiter) sweep() {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	idle := time.Duration(l.burst/l.rate*float64(time.Second)) + time.Minute
	for key, b := range l.buckets {
		if now.Sub(b.last) > idle {
			delete(l.buckets, key)
		}
	}
}

// quota is a keyed budget that resets every period (daily upload volume).
type quota struct {
	mu     sync.Mutex
	limit  int64
	period time.Duration
	used   map[string]*quotaUse
	now    func() time.Time
}

type quotaUse struct {
	amount int64
	start  time.Time
}

func newQuota(limit int64, period time.Duration, now func() time.Time) *quota {
	return &quota{limit: limit, period: period, used: make(map[string]*quotaUse), now: now}
}

// remaining returns how much of the budget key has left in this period.
func (q *quota) remaining(key string) int64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	u := q.used[key]
	if u == nil || q.now().Sub(u.start) >= q.period {
		return q.limit
	}
	return q.limit - u.amount
}

// spend records usage.
func (q *quota) spend(key string, amount int64) {
	now := q.now()
	q.mu.Lock()
	defer q.mu.Unlock()
	u := q.used[key]
	if u == nil || now.Sub(u.start) >= q.period {
		u = &quotaUse{start: now}
		q.used[key] = u
	}
	u.amount += amount
}

func (q *quota) sweep() {
	now := q.now()
	q.mu.Lock()
	defer q.mu.Unlock()
	for key, u := range q.used {
		if now.Sub(u.start) >= q.period {
			delete(q.used, key)
		}
	}
}

// seenSet remembers recently seen keys, bounded in size. It makes envelope
// submission idempotent: a client that retries after a lost response does
// not deliver the same envelope twice.
type seenSet struct {
	mu    sync.Mutex
	keys  map[string]struct{}
	order []string
	max   int
}

func newSeenSet(max int) *seenSet {
	return &seenSet{keys: make(map[string]struct{}, max), max: max}
}

// add records key and reports whether it was new.
func (s *seenSet) add(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.keys[key]; dup {
		return false
	}
	if len(s.order) >= s.max {
		drop := s.max / 4
		for _, old := range s.order[:drop] {
			delete(s.keys, old)
		}
		s.order = append(s.order[:0], s.order[drop:]...)
	}
	s.keys[key] = struct{}{}
	s.order = append(s.order, key)
	return true
}

// remove forgets a key (the submission it guarded did not go through).
func (s *seenSet) remove(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.keys, key)
}
