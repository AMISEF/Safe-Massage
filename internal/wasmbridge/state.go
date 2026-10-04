// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

//go:build js && wasm

// Package wasmbridge is the wasm build's JS boundary. It is the browser
// equivalent of client.Client + a CLI transport (cmd/worker, cmd/offline,
// ...) combined — but split into one small file per concern instead of one
// monolithic main.go, the same way cmd/worker itself is split across
// worker.go / register.go / envolpe.go / connect.go / encrypt.go / ...
//
//	state.go       shared in-memory state + its JSON shape
//	jsutil.go      generic Go <-> js.Value plumbing (no protocol logic)
//	identity.go    init / id / exportIdentity / importIdentity
//	handshake.go   createOffer / acceptOffer / finishHandshake
//	message.go     encrypt / decrypt (local ratchet, no networking)
//	relay.go       optional live transport: connectWorker / send* / receive
//	listen.go      auto-dispatching poll, mirrors `safemassage worker listen`
//	encoding.go    proquint helpers, for parity with offline mode's codec
//	contacts.go    SafeMassage.contacts.* — same internal/contacts.Store as `safemassage contacts`
//	sessions.go    SafeMassage.sessions.* — introspection over st.Sessions, fingerprinting
//	context.go     SafeMassage.context.* — multi-message context management
//	version.go     SafeMassage.version() — build/API-revision info
//	register.go    wires every js.FuncOf above onto the `SafeMassage` JS global
//
// cmd/safemassage-wasm/main.go itself is now just a build-tag + Register() call.
package wasmbridge

import (
	"sync"

	"github.com/AMISEF/safe-massage/client"
	"github.com/AMISEF/safe-massage/core"
	"github.com/AMISEF/safe-massage/crypto"
	"github.com/AMISEF/safe-massage/internal/contacts"
	"github.com/AMISEF/safe-massage/internal/multimsg"
	"github.com/AMISEF/safe-massage/internal/relay"
	"golang.org/x/crypto/ed25519"
)

// state is the in-memory analogue of client.Client, minus disk persistence
// (client.SaveClient/LoadClient shell out to os.ReadFile/os.WriteFile,
// which have no meaningful target in a browser sandbox). The JS side owns
// persistence: call exportIdentity() and stash the result wherever it
// likes (localStorage, IndexedDB, ...), then importIdentity() to resume.
type state struct {
	mu sync.Mutex

	Id               string             `json:"id"`
	IdentityPrivate  ed25519.PrivateKey `json:"identityPrivate"`
	IdentityPublic   ed25519.PublicKey  `json:"identityPublic"`
	DilithiumPrivate []byte             `json:"dilithiumPrivate"`
	DilithiumPublic  []byte             `json:"dilithiumPublic"`

	Sessions map[string]*crypto.SecurePeer `json:"sessions"`

	// Contacts is the wasm build's in-memory analogue of internal/contacts'
	// on-disk store: same Store type (reused, not reimplemented — see
	// contacts.go), just never Load()/Save()'d to a filesystem the browser
	// doesn't have. JS owns persistence the same way it does for identity:
	// exportContacts()/importContacts(), stash it wherever it likes.
	//
	// Deliberately its own field rather than folded into exportIdentity's
	// JSON: contacts are a global address book, not part of any one
	// identity (see internal/contacts' package doc), so an identity
	// import/export must not clobber it.
	Contacts *contacts.Store `json:"-"`

	eng *core.Engine

	// ActiveClient is the in-memory client.Client wrapping the identity
	// fields above. It is the handle that multimsg.NewFanout requires for
	// encrypt/decrypt and session lookups. Excluded from JSON export —
	// it's a runtime handle reconstructed from the identity fields on
	// init/import, not persisted data.
	ActiveClient *client.Client `json:"-"`

	// Live relay connection, if any. Deliberately excluded from the JSON
	// export — it's a runtime handle, not identity/session data, and a
	// fresh page load reconnects explicitly via connectWorker() rather
	// than trying to resurrect an http.Client-ish thing from JSON.
	relayConn relay.Relay `json:"-"`
	relayKind string      `json:"-"` // "worker" | "" (not connected)

	// Multi-message fanout state. These are in-memory only (no browser
	// filesystem) and are initialized when the first context operation
	// is requested.
	ContextStore  multimsg.ContextStore  `json:"-"`
	DeliveryStore multimsg.DeliveryStore `json:"-"`
	Fanout        *multimsg.Fanout       `json:"-"`
}

var st = &state{
	eng:      core.NewEngine(),
	Contacts: &contacts.Store{Contacts: make(map[string]contacts.Contact)},
}

// replaceIdentityLocked swaps the active identity for a freshly parsed one.
// Caller holds st.mu. Field-wise assignment (not `*st = loaded`) because the
// struct embeds a sync.Mutex, which must not be copied; it also lets us
// reset derived state (fanout/context stores) that belonged to the old
// identity and is deliberately excluded from the exported JSON.
func replaceIdentityLocked(loaded *state) {
	st.Id = loaded.Id
	st.IdentityPrivate = loaded.IdentityPrivate
	st.IdentityPublic = loaded.IdentityPublic
	st.DilithiumPrivate = loaded.DilithiumPrivate
	st.DilithiumPublic = loaded.DilithiumPublic
	st.Sessions = loaded.Sessions
	// Contacts / eng are already set on loaded by the caller (global, shared).
	st.Contacts = loaded.Contacts
	st.eng = loaded.eng
	st.ActiveClient = loaded.ActiveClient
	// Relay connection: dropped on import — JS reconnects explicitly.
	st.relayConn = nil
	st.relayKind = ""
	// Derived multi-message state belongs to the old identity.
	st.ContextStore = nil
	st.DeliveryStore = nil
	st.Fanout = nil
}
