// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

package messenger

import (
	"bytes"
	"errors"
	"sort"
	"time"

	"github.com/AMISEF/safe-massage/core"
	"github.com/AMISEF/safe-massage/crypto"
	"github.com/AMISEF/safe-massage/internal/authproto"
	"github.com/mr-tron/base58"
)

// Errors callers are expected to branch on.
var (
	// ErrBadPeerID: the peer ID is malformed or is the account's own.
	ErrBadPeerID = errors.New("invalid peer ID")
	// ErrNoSession: nothing is established with this peer yet. Start a
	// handshake and retry once it completes.
	ErrNoSession = errors.New("no secure session with this peer")
	// ErrDuplicate: this offer or message was already processed. Safe to
	// acknowledge and drop — the relay delivered it twice.
	ErrDuplicate = errors.New("already processed")
	// ErrUndecryptable: the message authenticates under none of the sessions
	// held for its sender. The two sides have drifted apart (typically one
	// restored a backup); a fresh handshake repairs it.
	ErrUndecryptable = errors.New("message does not match any session held for this peer")
	// ErrNoPending: an answer arrived for an offer this account is not
	// waiting on (stale, replayed, or superseded). Safe to drop.
	ErrNoPending = errors.New("no pending offer matches this answer")
)

// Re-keying policy.
//
// The Double Ratchet inside a session heals with X25519 only, so on its own
// it would not recover from a compromise against an adversary who can break
// elliptic curves. Replacing the whole session with a fresh hybrid exchange
// at a bounded interval does: after a re-key, every key in use again depends
// on a Kyber768 secret the attacker never saw.
const (
	rekeyAfter         = 7 * 24 * time.Hour
	rekeyAfterMessages = 2000

	// maxPending bounds how many unanswered offers are kept per peer.
	// Keeping more than one means an answer to an earlier offer is still
	// usable after a re-offer, so nothing sent on it is lost.
	maxPending = 3
	// reofferAfter: when a competing offer is ignored (see HandleOffer) and
	// our own offer is at least this old, send a fresh one in case the first
	// never arrived.
	reofferAfter = time.Minute
	// maxSeenOffers bounds the replay cache per peer.
	maxSeenOffers = 2048
)

// slot is one session with a peer plus the bookkeeping around it.
type slot struct {
	Session *crypto.SecurePeer `json:"session"`
	// Epoch orders the sessions with one peer: higher is newer.
	Epoch uint64 `json:"epoch"`
	// At is when the offer was created (pending) or the session was
	// established, in Unix seconds.
	At       int64  `json:"at"`
	Sent     uint64 `json:"sent"`
	Received uint64 `json:"received"`
}

// peerState is everything held for one peer.
//
//	Current   used to send; tried first to receive
//	Next      accepted from the peer's offer while Current was still in use;
//	          receive-only until the peer proves it finished the handshake
//	Previous  the session Current replaced; receive-only, for frames that
//	          were already in flight
//	Pending   our own offers still waiting for an answer
type peerState struct {
	Current  *slot   `json:"current,omitempty"`
	Next     *slot   `json:"next,omitempty"`
	Previous *slot   `json:"previous,omitempty"`
	Pending  []*slot `json:"pending,omitempty"`

	// SeenOffers maps offer ID → first-seen time. It outlives individual
	// sessions so a replayed offer is refused across re-keys.
	SeenOffers map[string]int64 `json:"seenOffers,omitempty"`
	// LastEpoch is the highest epoch handed out so far.
	LastEpoch uint64 `json:"lastEpoch"`
}

func (ps *peerState) empty() bool {
	return ps.Current == nil && ps.Next == nil && ps.Previous == nil &&
		len(ps.Pending) == 0 && len(ps.SeenOffers) == 0
}

func (ps *peerState) nextEpoch() uint64 {
	ps.LastEpoch++
	return ps.LastEpoch
}

func (ps *peerState) rememberOffer(key string, at int64) {
	if ps.SeenOffers == nil {
		ps.SeenOffers = make(map[string]int64)
	}
	ps.SeenOffers[key] = at
	if len(ps.SeenOffers) <= maxSeenOffers {
		return
	}
	// Drop the oldest half. Only the peer itself can add entries (each one
	// needs a validly signed offer), so this is housekeeping, not a defence.
	times := make([]int64, 0, len(ps.SeenOffers))
	for _, t := range ps.SeenOffers {
		times = append(times, t)
	}
	sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
	cutoff := times[len(times)/2]
	for k, t := range ps.SeenOffers {
		if t < cutoff {
			delete(ps.SeenOffers, k)
		}
	}
}

func (a *Account) peer(peerID string) *peerState {
	ps, ok := a.peers[peerID]
	if !ok {
		ps = &peerState{}
		a.peers[peerID] = ps
	}
	return ps
}

func (a *Account) checkPeerID(peerID string) error {
	if !authproto.ValidPeerID(peerID) || peerID == a.id {
		return ErrBadPeerID
	}
	return nil
}

func (a *Account) unix() int64 { return a.now().Unix() }

// ── Handshake ────────────────────────────────────────────────────────────────

// StartHandshake creates a signed offer for peerID and remembers it as
// pending. Send the returned bytes to the peer as an offer envelope.
func (a *Account) StartHandshake(peerID string) ([]byte, error) {
	if err := a.checkPeerID(peerID); err != nil {
		return nil, err
	}
	session, wire, err := a.eng.CreateOffer(a.id, a.idPriv, a.idPub, a.dilPriv, a.dilPub, peerID)
	if err != nil {
		return nil, err
	}
	ps := a.peer(peerID)
	ps.Pending = append(ps.Pending, &slot{Session: session, At: a.unix()})
	if len(ps.Pending) > maxPending {
		ps.Pending = ps.Pending[len(ps.Pending)-maxPending:]
	}
	return wire, nil
}

// OfferResult is the outcome of HandleOffer.
type OfferResult struct {
	PeerID string
	// Answer is the answer envelope to send back. Empty when Ignored.
	Answer []byte
	// Ignored is set when the offer lost a simultaneous-handshake tie-break:
	// the peer will accept our offer instead.
	Ignored bool
	// Reoffer, when set, is a fresh offer to send to the peer (our earlier
	// one was old enough that it may never have arrived).
	Reoffer []byte
}

// HandleOffer processes an incoming offer.
//
// Simultaneous handshakes: if both sides send an offer before seeing the
// other's, completing both would leave each side on a different session.
// The tie-break is the peer ID: the lower ID's offer wins. The winner
// ignores the competing offer; the loser accepts it and abandons its own.
// Both sides apply the same rule to the same two IDs, so they converge
// without another round trip.
func (a *Account) HandleOffer(wire []byte) (*OfferResult, error) {
	offer, err := core.DecodeOffer(wire)
	if err != nil {
		return nil, err
	}
	sender := offer.SenderId
	if err := a.checkPeerID(sender); err != nil {
		return nil, err
	}
	if len(offer.OfferID) == 0 {
		return nil, errors.New("offer has no ID")
	}
	offerKey := base58.Encode(offer.OfferID)

	ps := a.peers[sender]
	if ps != nil {
		if _, seen := ps.SeenOffers[offerKey]; seen {
			return nil, ErrDuplicate
		}
		if len(ps.Pending) > 0 && a.id < sender {
			res := &OfferResult{PeerID: sender, Ignored: true}
			newest := ps.Pending[len(ps.Pending)-1]
			if a.unix()-newest.At >= int64(reofferAfter/time.Second) {
				if res.Reoffer, err = a.StartHandshake(sender); err != nil {
					return nil, err
				}
			}
			return res, nil
		}
	}

	// AcceptOffer verifies both signatures and the ID binding before it
	// returns a session; nothing below runs for a forged offer.
	_, session, answer, err := a.eng.AcceptOffer(a.id, a.idPriv, a.idPub, a.dilPriv, a.dilPub, nil, wire)
	if err != nil {
		return nil, err
	}
	session.SeenOffers = nil // tracked per peer below, not per session

	ps = a.peer(sender)
	now := a.unix()
	ps.rememberOffer(offerKey, now)
	ps.Pending = nil // the peer's offer supersedes any of ours

	sl := &slot{Session: session, Epoch: ps.nextEpoch(), At: now}
	if ps.Current == nil {
		// First contact: nothing to protect, start using it right away.
		ps.Current = sl
	} else {
		// Re-key: keep sending on Current until the peer shows (by sending
		// on the new session) that it completed the handshake. If the answer
		// is lost, nothing breaks — Current simply stays in use.
		ps.Next = sl
	}
	return &OfferResult{PeerID: sender, Answer: answer}, nil
}

// AnswerResult is the outcome of HandleAnswer.
type AnswerResult struct {
	PeerID string
	// Confirm is a message envelope to send to the peer straight away. It
	// tells the responder the handshake completed, so it can switch over.
	Confirm []byte
}

// HandleAnswer completes a handshake this account started.
func (a *Account) HandleAnswer(wire []byte) (*AnswerResult, error) {
	answer, err := core.DecodeAnswer(wire)
	if err != nil {
		return nil, err
	}
	sender := answer.SenderId
	if err := a.checkPeerID(sender); err != nil {
		return nil, err
	}
	ps := a.peers[sender]
	if ps == nil {
		return nil, ErrNoPending
	}
	var sl *slot
	for _, p := range ps.Pending {
		if len(p.Session.OfferID) > 0 && bytes.Equal(p.Session.OfferID, answer.OfferID) {
			sl = p
			break
		}
	}
	if sl == nil {
		return nil, ErrNoPending
	}

	// FinishHandshake leaves the pending session untouched unless every
	// check passes, so a forged answer cannot use up the offer.
	if _, err := a.eng.FinishHandshake(a.id, sl.Session, wire); err != nil {
		return nil, err
	}

	sl.Epoch = ps.nextEpoch()
	sl.At = a.unix()
	if ps.Current != nil {
		ps.Previous = ps.Current
	}
	ps.Current = sl
	ps.Pending = nil
	// ps.Next (if any) stays: frames sent on it may still be in flight. Its
	// epoch is now lower than Current's, so it can no longer be promoted.

	confirm, err := a.encrypt(ps, KindConfirm, nil)
	if err != nil {
		return nil, err
	}
	return &AnswerResult{PeerID: sender, Confirm: confirm}, nil
}

// ── Messages ─────────────────────────────────────────────────────────────────

// Encrypt encrypts an application payload for peerID on the current session.
func (a *Account) Encrypt(peerID string, payload []byte) ([]byte, error) {
	ps := a.peers[peerID]
	if ps == nil || ps.Current == nil {
		return nil, ErrNoSession
	}
	return a.encrypt(ps, KindApp, payload)
}

func (a *Account) encrypt(ps *peerState, kind byte, payload []byte) ([]byte, error) {
	wire, err := ps.Current.Session.Encrypt(a.id, frame(kind, payload))
	if err != nil {
		return nil, err
	}
	ps.Current.Sent++
	return wire, nil
}

// Incoming is a decrypted message.
type Incoming struct {
	PeerID  string
	Kind    byte
	Payload []byte
	// Promoted reports that this message switched the peer over to a newer
	// session (the re-key completed on this side).
	Promoted bool
}

// Decrypt authenticates and decrypts a message envelope.
//
// The sender named in the frame only selects which peer's sessions to try;
// it is trusted once the frame authenticates under one of them. A frame that
// fails changes nothing.
func (a *Account) Decrypt(wire []byte) (*Incoming, error) {
	claimed, err := crypto.SenderIDFromFrame(wire)
	if err != nil {
		return nil, err
	}
	ps := a.peers[claimed]
	if ps == nil || (ps.Current == nil && ps.Next == nil && ps.Previous == nil) {
		return nil, ErrNoSession
	}

	for _, sl := range []*slot{ps.Current, ps.Next, ps.Previous} {
		if sl == nil {
			continue
		}
		_, plaintext, err := sl.Session.Decrypt(wire)
		switch {
		case errors.Is(err, crypto.ErrBadTag):
			continue // not this session's key — try the next one
		case errors.Is(err, crypto.ErrReplay):
			return nil, ErrDuplicate
		case err != nil:
			return nil, err
		}
		sl.Received++

		promoted := false
		if sl == ps.Next && (ps.Current == nil || sl.Epoch > ps.Current.Epoch) {
			ps.Previous, ps.Current, ps.Next = ps.Current, sl, nil
			promoted = true
		}

		kind, payload, err := unframe(plaintext)
		if err != nil {
			return nil, err
		}
		return &Incoming{PeerID: claimed, Kind: kind, Payload: payload, Promoted: promoted}, nil
	}
	return nil, ErrUndecryptable
}

// ── Introspection ────────────────────────────────────────────────────────────

// Status describes the session state with one peer.
type Status struct {
	// Established: messages can be sent now.
	Established bool
	// Pending: an offer of ours is waiting for an answer.
	Pending bool
	// PendingSince is when the newest pending offer was created (Unix
	// seconds), 0 if none.
	PendingSince int64
	// NeedsRekey: the session is due for a fresh hybrid exchange.
	NeedsRekey bool
	// Since is when the current session was established (Unix seconds).
	Since int64
	// Epoch counts sessions established with this peer so far.
	Epoch uint64
}

// PeerStatus reports the session state with peerID.
func (a *Account) PeerStatus(peerID string) Status {
	ps := a.peers[peerID]
	if ps == nil {
		return Status{}
	}
	st := Status{Established: ps.Current != nil, Pending: len(ps.Pending) > 0}
	if st.Pending {
		st.PendingSince = ps.Pending[len(ps.Pending)-1].At
	}
	if ps.Current != nil {
		st.Since = ps.Current.At
		st.Epoch = ps.Current.Epoch
		st.NeedsRekey = a.needsRekey(peerID, ps)
	}
	return st
}

func (a *Account) needsRekey(peerID string, ps *peerState) bool {
	if ps.Current == nil || len(ps.Pending) > 0 {
		return false
	}
	if ps.Next != nil && ps.Next.Epoch > ps.Current.Epoch {
		return false // the peer already started one
	}
	maxAge := int64(rekeyAfter / time.Second)
	maxMessages := uint64(rekeyAfterMessages)
	if a.id > peerID {
		// Stagger the two sides so the usual case is one offer, not two
		// that then have to be tie-broken.
		maxAge += maxAge / 4
		maxMessages += maxMessages / 4
	}
	return a.unix()-ps.Current.At >= maxAge || ps.Current.Sent+ps.Current.Received >= maxMessages
}

// ClaimedSender returns the sender ID named in a message frame without
// authenticating it, or "" if the frame cannot be parsed. It is only good
// for deciding which conversation a failed message belongs to.
func ClaimedSender(wire []byte) string {
	id, err := crypto.SenderIDFromFrame(wire)
	if err != nil || !authproto.ValidPeerID(id) {
		return ""
	}
	return id
}
