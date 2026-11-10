// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

package server

import (
	"sync"
	"time"
)

// hub tracks which accounts have a client waiting on the server right now.
// It wakes a waiting client when something arrives for it, carries the
// short-lived signals (typing) that are never stored, and answers presence
// queries.
//
// Delivery is long-polling rather than a socket: a client asks "anything
// after sequence N?" and the request is held until something arrives or a
// timeout passes. It needs nothing special from proxies or CDNs and makes
// acknowledgement trivial — the next request says how far the client got.
type hub struct {
	mu       sync.Mutex
	waiting  map[string]*waiter
	lastSeen map[string]time.Time
	now      func() time.Time
}

// Signal is an ephemeral notice relayed only to a client that is connected
// at that moment.
type Signal struct {
	From string `json:"from"`
	Kind string `json:"kind"`
	Time int64  `json:"ts"`
}

type waiter struct {
	device   string        // identifies the browser tab holding the poll
	wake     chan struct{} // buffered(1): something may be waiting
	replaced chan struct{} // closed when another device took over
	signals  []Signal
}

const (
	// onlineGrace keeps an account "online" across the gap between two
	// consecutive polls.
	onlineGrace = 40 * time.Second
	maxSignals  = 32
)

func newHub(now func() time.Time) *hub {
	return &hub{waiting: make(map[string]*waiter), lastSeen: make(map[string]time.Time), now: now}
}

// attach registers a waiting client for an account. An account has one live
// client at a time: a poll from a different device displaces the previous
// one, which is told so (its `replaced` channel closes).
func (h *hub) attach(peerID, device string) *waiter {
	w := &waiter{device: device, wake: make(chan struct{}, 1), replaced: make(chan struct{})}
	h.mu.Lock()
	defer h.mu.Unlock()
	if old := h.waiting[peerID]; old != nil {
		if old.device == device {
			// Same tab reconnecting: carry over signals it has not seen.
			w.signals = old.signals
		}
		close(old.replaced)
	}
	h.waiting[peerID] = w
	h.lastSeen[peerID] = h.now()
	return w
}

// detach removes the waiter if it is still the registered one.
func (h *hub) detach(peerID string, w *waiter) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.waiting[peerID] == w {
		delete(h.waiting, peerID)
	}
	h.lastSeen[peerID] = h.now()
}

// notify wakes the account's waiting client, if any.
func (h *hub) notify(peerID string) {
	h.mu.Lock()
	w := h.waiting[peerID]
	h.mu.Unlock()
	if w != nil {
		select {
		case w.wake <- struct{}{}:
		default:
		}
	}
}

// signal queues an ephemeral signal for a connected client. It is dropped
// when the account is not connected — signals are never stored.
func (h *hub) signal(peerID string, sig Signal) {
	h.mu.Lock()
	w := h.waiting[peerID]
	if w != nil && len(w.signals) < maxSignals {
		w.signals = append(w.signals, sig)
	}
	h.mu.Unlock()
	if w != nil {
		select {
		case w.wake <- struct{}{}:
		default:
		}
	}
}

// takeSignals returns and clears the waiter's queued signals.
func (h *hub) takeSignals(w *waiter) []Signal {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := w.signals
	w.signals = nil
	return out
}

// online reports whether the account has a client connected (or had one
// within the grace period).
func (h *hub) online(peerID string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.waiting[peerID] != nil {
		return true
	}
	seen, ok := h.lastSeen[peerID]
	return ok && h.now().Sub(seen) < onlineGrace
}

// forget drops presence state for an account (on deletion).
func (h *hub) forget(peerID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if w := h.waiting[peerID]; w != nil {
		close(w.replaced)
		delete(h.waiting, peerID)
	}
	delete(h.lastSeen, peerID)
}

// sweep drops stale last-seen entries.
func (h *hub) sweep() {
	h.mu.Lock()
	defer h.mu.Unlock()
	cutoff := h.now().Add(-10 * onlineGrace)
	for id, seen := range h.lastSeen {
		if seen.Before(cutoff) && h.waiting[id] == nil {
			delete(h.lastSeen, id)
		}
	}
}
