# Safe Massage in the browser (WebAssembly)

`cmd/safemassage-wasm` compiles Safe Massage to WASM and exposes it to JavaScript
as a global `SafeMassage` object. It reuses the same `core.Engine` +
`crypto.SecurePeer` as the CLI, and — as of this revision — the same
Router/shard relay `safemassage worker` uses, live from the browser.

## Layout

All logic lives in `internal/wasmbridge`, one small file per concern —
not one large `main.go`:

```
internal/wasmbridge/
  state.go       shared in-memory state (the wasm analogue of client.Client)
  jsutil.go      generic Go <-> js.Value plumbing, no protocol logic
  identity.go    init / id / exportIdentity / importIdentity
  handshake.go   createOffer / acceptOffer / finishHandshake
  message.go     encrypt / decrypt (local ratchet, no networking)
  relay.go       optional live transport: connectWorker / send* / receive
  listen.go      auto-dispatching poll, mirrors `safemassage worker listen`
  encoding.go    proquint helpers (parity with offline mode's codec)
  contacts.go    SafeMassage.contacts.* — same internal/contacts.Store as `safemassage contacts`
  sessions.go    SafeMassage.sessions.* — introspection over st.Sessions, fingerprinting
  context.go     SafeMassage.context.* — multi-message context management (fan-out)
  version.go     SafeMassage.version() — build/API-revision info
  register.go    wires every js.FuncOf above onto the `SafeMassage` JS global

cmd/safemassage-wasm/main.go   build tag + wasmbridge.Register() + select{}
```

Each concern gets its own file, the same way `cmd/worker` is split across
`worker.go` / `register.go` / `envolpe.go` / `connect.go` / `encrypt.go` /
... instead of one command doing everything, and the same way `cmd/offline`
splits `offer.go` / `accept.go` / `finish.go` / `encrypt.go` / `decrypt.go`.
`register.go` is the wasm build's answer to that pattern: it is the one
place that ever mounts a new call onto the `SafeMassage` global, mirroring how
`cmd/root.go` is the one place every CLI command group gets mounted onto
the root `cobra.Command`.

`main.go` carries no protocol logic, so growing the JS surface never
means growing `main.go`.

## Why the relay "just works" in wasm

Earlier drafts of this feature assumed the CLI's `worker`/`proxy`
transports couldn't be reused because they use `net/http`, which used to
need OS sockets. That's no longer the constraint: since **Go 1.21**,
`net/http` under `GOOS=js GOARCH=wasm` transparently uses the browser's
`fetch()` API as its `RoundTripper` (`net/http/roundtrip_js.go` in the Go
source tree). `go.mod` here targets Go 1.25, well past that.

So `internal/relay/worker.Adapter` — the exact same Router-client +
shard-HTTP code `cmd/worker` uses — compiles and runs unmodified under
wasm. Nothing about Router discovery, mailbox capability caching, replica
fallback, or sender-auth signing needed to be reimplemented for the
browser; `internal/wasmbridge/relay.go` just constructs one and drives it
with the same helpers `cmd/worker` uses:

- `relay.SendEnvelope(ctx, r, senderPriv, recipientPubKey, type, data)`
  and `relay.WrapEnvelope`/`relay.PeerIDToEd25519Pub` — promoted out of
  what used to be `cmd/worker`-private `envolpe.go` into
  `internal/relay/relay.go`, so both the CLI and the wasm bridge call the
  *same* function instead of two copies that could drift.
- `workerrelay.UnwrapEnvelope` — already exported, unchanged.

**Not wired up:** the proxy transport. `internal/relay/proxy.Adapter.Send`
doesn't actually satisfy `relay.Relay` today (its signature is missing
the `senderPriv` parameter the interface requires), so nothing in the
existing codebase — worker transport included — can use it
polymorphically yet. That's a pre-existing gap, not something the wasm
build introduced; flagging it here rather than papering over it inside
the bridge.

**Still not included:** `internal/registry`, the CLI's transport-picker
registry behind `safemassage shell` — it assumes a terminal REPL loop, which
has no browser-tab equivalent. The bridge's own `register.go` plays the
analogous role (one explicit place that wires up every JS-visible
function), just without the `init()`-blank-import auto-discovery the CLI
registry uses, since a browser tab doesn't need to offer a menu of
multiple transports the way an interactive shell does — JS decides what
to wire up by calling `SafeMassage.relay.connectWorker(...)` or not.

`internal/contacts` **is** wired up (`SafeMassage.contacts.*`, see below) —
same `Store` type `safemassage contacts` uses, same mutations, just backed by
in-memory state instead of `Store.Load()`/`Store.Save()`'s
`os.ReadFile`/`os.WriteFile`, which have no target in a browser sandbox.
JS owns persistence via `exportContacts()`/`importContacts()`, same
split as identity.

## Building

```bash
./cmd/safemassage-wasm/build.sh            # -> web/wasm/{safemassage.wasm,wasm_exec.js}
./cmd/safemassage-wasm/build.sh dist/wasm  # custom output dir
```

Requires a Go toolchain with `GOOS=js GOARCH=wasm` support (Go 1.25, same
as `go.mod`). The Go dependency graph (`wazero`, `x/crypto`, `mr-tron/base58`,
`AMISEF/amisewire`) is pure Go and does not require cgo. Kyber768 and Dilithium3
run in the checked-in Rust guest at `internal/pqc/pqc.wasm`; wazero interprets
that guest inside the outer Go WebAssembly instance. The Rust guest imports
no browser, WASI, operating-system or networking APIs. The browser build uses
the same guest as the CLI and requires only Go to build. Rebuilding the guest
is a separate maintenance step; see [pqc-rust.md](pqc-rust.md).

## Loading it

```html
<script src="wasm_exec.js"></script>
<script>
  const go = new Go();
  WebAssembly.instantiateStreaming(fetch("safemassage.wasm"), go.importObject)
    .then((result) => {
      go.run(result.instance);
      // window.SafeMassage is now available
    });
</script>
```

## Serving it: why `file://` doesn't work

Opening `web/index.html` directly by double-clicking it (a `file://…`
URL) will **not** work — you'll see the page but `SafeMassage` will never
appear, usually with `fetch` or CORS errors in the console. This isn't a
Safe Massage bug, it's the browser:

- `WebAssembly.instantiateStreaming(fetch("safemassage.wasm"), ...)` requires
  `fetch()` to actually succeed. Under `file://`, most browsers refuse to
  `fetch()` a sibling file at all (no HTTP response = no `Content-Type`,
  which `instantiateStreaming` needs), and Chrome additionally blocks
  cross-origin-looking requests between local files as a CORS violation.
- `safemassage.wasm` is ~11 MB uncompressed. Streaming compilation
  (`instantiateStreaming`) starts compiling as bytes arrive; without it
  the whole file must download and buffer before compilation can even
  start, which is slow and, over `file://`, doesn't happen reliably
  anyway.

The fix is always the same: **serve the directory over HTTP**, even
locally. From the repo root (after running `./cmd/safemassage-wasm/build.sh`,
see below):

```bash
python3 -m http.server 8000
```

then open **http://localhost:8000/web/** — not `web/index.html` via the
file picker. Any static file server works identically (`npx serve`,
`caddy file-server`, nginx, etc.) — `python3 -m http.server` is just the
one guaranteed to already be on your machine. This applies to *any* page
that loads `safemassage.wasm`, not just the bundled demo — plan on a real
(even if purely local) HTTP server for every environment you run this
in, including CI smoke tests.

If you deploy `web/` to a real host (GitHub Pages, S3, nginx, ...), make
sure it serves `.wasm` with `Content-Type: application/wasm` — most
static hosts do this automatically, but if `instantiateStreaming` throws
a `CompileError` about the response's MIME type, that's the header to
check first.

## JS API

All calls are synchronous and return either a plain object or
`{ error: "..." }` — check `.error` before using the result.

```js
// Identity
SafeMassage.init()                     // -> { id }             new identity, replaces active one
SafeMassage.id()                       // -> "3xk9...s"          current peer id, or ""
SafeMassage.exportIdentity()           // -> JSON string          persist this (localStorage, IDB, ...)
SafeMassage.importIdentity(json)       // -> { id }               restore a previously exported identity

// Handshake (payloads are base64 of compact amisewire binary — see
// https://github.com/AMISEF/AmiseWire; move them however you like,
// or hand them straight to SafeMassage.relay.send* below)
SafeMassage.createOffer(peerId)        // -> { offer }
SafeMassage.acceptOffer(offerB64)      // -> { senderId, answer }
SafeMassage.finishHandshake(answerB64) // -> { peerId }

// Messaging (requires an established session with peerId)
SafeMassage.encrypt(peerId, text)      // -> { ciphertext }       ciphertext is base64, amisewire-framed
SafeMassage.decrypt(payloadB64)        // -> { senderId, plaintext }

// Relay — the same Router/shard network `safemassage worker` uses
SafeMassage.relay.connectWorker(routerUrl) // -> { ok }                            synchronous
SafeMassage.relay.disconnect()             // -> { ok }                            synchronous
SafeMassage.relay.status()                 // -> { connected, kind }               synchronous
await SafeMassage.relay.register()         // -> { pubkey }                        async; optional, send/receive register lazily too
await SafeMassage.relay.sendOffer(peerId, offerB64)     // -> { ok }              async
await SafeMassage.relay.sendAnswer(peerId, answerB64)   // -> { ok }              async
await SafeMassage.relay.sendMessage(peerId, cipherB64)  // -> { ok }              async
await SafeMassage.relay.receive()          // -> { envelopes: [{ type, data }, ...] }  async
                                       //    type: 1=offer 2=answer 3=message 4=multi-msg; data is base64.
                                       //    Types 1–3 feed straight into acceptOffer/finishHandshake/
                                       //    decrypt — or skip the plumbing and use relay.listen() below,
                                       //    which also handles type 4 (group messages) for you.

// listen() — one poll-and-dispatch pass, same as `safemassage worker listen`:
// auto-answers offers, auto-finishes answers, decrypts messages, processes
// group deliveries. Returns { events: [...] } with the same shapes as the
// CLI's `listen --format json`, including group_message events.
await SafeMassage.relay.listen()           // -> { events: [{ type, peer?, sender?, message?, context?, ... }] }

// Encoding — parity with offline mode's human-readable codec
SafeMassage.encoding.toProquint(base64)    // -> { proquint: "lusab-babad-..." }
SafeMassage.encoding.fromProquint(words)   // -> { data: base64 }

// Offline mode — createOffer/acceptOffer/finishHandshake/encrypt/decrypt
// above ARE offline mode: no networking happens in any of them, same as
// `safemassage offline`. This namespace is the same five functions under the
// names that match `safemassage offline offer/accept/finish/encrypt/decrypt`,
// for callers who never touch SafeMassage.relay.* and want that made explicit
// rather than inferring it from the absence of a relay call.
SafeMassage.offline.offer(peerId)          // === createOffer
SafeMassage.offline.accept(offerB64)       // === acceptOffer
SafeMassage.offline.finish(answerB64)      // === finishHandshake
SafeMassage.offline.encrypt(peerId, text)  // === encrypt
SafeMassage.offline.decrypt(payloadB64)    // === decrypt
// Move offer/answer/ciphertext blobs out-of-band however you like — copy/
// paste, QR code, USB stick — exactly like the CLI's `-o file` / `--out b64`.

// Contacts — global address book, same internal/contacts.Store as
// `safemassage contacts`. No identity required.
SafeMassage.contacts.add(name, userId)         // -> { name, user_id }
SafeMassage.contacts.remove(name)              // -> { ok }
SafeMassage.contacts.rename(oldName, newName)  // -> { name, user_id }
SafeMassage.contacts.note(name, text)          // -> { ok }              "" clears it
SafeMassage.contacts.info(name)                // -> { name, user_id, note }
SafeMassage.contacts.list()                    // -> { contacts: [{ name, user_id, note }, ...] }
SafeMassage.contacts.resolve(nameOrId)         // -> { userId }           passthrough if unknown
SafeMassage.contacts.export()                  // -> JSON string          persist this
SafeMassage.contacts.import(json)              // -> { ok }               same shape as contacts.json

// Sessions — introspection over the live session map (createOffer/
// acceptOffer/finishHandshake populate it; nothing in the CLI needs this
// since each invocation is one-shot, but a long-lived browser tab does).
SafeMassage.sessions.list()          // -> { sessions: [{ peerId, status }, ...] }  status: "pending" | "established"
SafeMassage.sessions.has(peerId)     // -> { established, pending }
SafeMassage.sessions.drop(peerId)    // -> { ok }                         forget a peer / abandon a stalled handshake
SafeMassage.sessions.fingerprint(peerId) // -> { fingerprint }             proquint of the peer's identity key, for out-of-band verification

// Contexts — multi-message fan-out over independent 1:1 secure channels.
// This is NOT a group chat protocol — each recipient gets an independent
// ciphertext via their existing 1:1 session with the sender.
SafeMassage.context.createContext(name)              // -> { context_id, display_name, version, creator_id }
SafeMassage.context.list()                           // -> [{ context_id, display_name, version, creator_id }, ...]
SafeMassage.context.show(contextId)                  // -> { context_id, display_name, version, creator_id, members: [{ peer_id, policy }] }
SafeMassage.context.rename(contextId, newName)       // -> { context_id, display_name, version }   creator only, bumps signed version
SafeMassage.context.addMember(contextId, peerId)     // -> { ok }
SafeMassage.context.excludeMember(contextId, peerId) // -> { ok }               local delivery exclusion
SafeMassage.context.includeMember(contextId, peerId) // -> { ok }               re-enable excluded member
SafeMassage.context.muteMember(contextId, peerId)    // -> { ok, policy }       deliver, but suppress locally
SafeMassage.context.blockMember(contextId, peerId)   // -> { ok, policy }       no deliveries at all
SafeMassage.context.removeMember(contextId, peerId)  // -> { ok }               delete the local policy entry (NOT revocation)
SafeMassage.context.listMembers(contextId)           // -> [{ peer_id, policy }, ...]
SafeMassage.context.sendMulti(contextId, message)    // -> { message_id, deliveries: [{ recipient, status, error }], sent, pending, failed }
SafeMassage.context.getEffectiveRecipients(contextId) // -> [peer_id, ...]
SafeMassage.context.drop(contextId)                  // -> { ok }               delete locally; other members keep theirs

// Group receive — SafeMassage.relay.listen() dispatches multi-message
// deliveries (envelope type 4) automatically and returns:
//
//   { type: "group_message", sender, context_id, context,
//     message, encoding: "utf-8" | "base64", message_id }
//
// `context` is the creator-signed display name learned from the message
// itself (falling back to "group:<short id>" for unknown groups); duplicate
// redeliveries are deduped inside the bridge. This mirrors
// `safemassage worker listen`'s group_message event one-to-one.

// Misc
SafeMassage.version()                // -> { version, api }               build tag + JS-surface revision
```

### Example: two real browser peers, over the worker relay

```js
SafeMassage.init();
SafeMassage.relay.connectWorker("https://router.example.com");
await SafeMassage.relay.register();

// ... obtain the other peer's id out of band (they ran SafeMassage.id()) ...
const { offer } = SafeMassage.createOffer(otherPeerId);
await SafeMassage.relay.sendOffer(otherPeerId, offer);

// Poll periodically (e.g. setInterval) on both sides:
const { envelopes } = await SafeMassage.relay.receive();
for (const env of envelopes) {
  if (env.type === 1) {
    const { senderId, answer } = SafeMassage.acceptOffer(env.data);
    await SafeMassage.relay.sendAnswer(senderId, answer);
  } else if (env.type === 2) {
    const { peerId } = SafeMassage.finishHandshake(env.data);
    await SafeMassage.relay.sendMessage(peerId, SafeMassage.encrypt(peerId, "hi!").ciphertext);
  } else if (env.type === 3) {
    const { senderId, plaintext } = SafeMassage.decrypt(env.data);
    console.log(senderId, plaintext);
  }
}
```

### Example: two identities in one tab (self-handshake, for local testing)

```js
SafeMassage.init();
const bob = SafeMassage.id();
const bobExport = SafeMassage.exportIdentity();

SafeMassage.init();
const alice = SafeMassage.id();
const aliceExport = SafeMassage.exportIdentity();

const { offer } = SafeMassage.createOffer(bob);

SafeMassage.importIdentity(bobExport);
const { answer } = SafeMassage.acceptOffer(offer);

SafeMassage.importIdentity(aliceExport);
SafeMassage.finishHandshake(answer);
const { ciphertext } = SafeMassage.encrypt(bob, "hello");
```

A single Go/wasm instance holds one active identity at a time (mirrors
the CLI's single-active-`Client` model). Juggling multiple identities in
one page means swapping via `exportIdentity`/`importIdentity` — fine for
a demo/tab-per-peer setup; a session-keyed registry replacing the single
global `state` is the natural next step for a real multi-identity UI (see
`web/index.html` for a two-tab, real-relay demo built on top of exactly
this API).

## Where this goes next

- Multiple concurrent identities in one page without export/import
  juggling (replace the single global `state` with a session-keyed map).
- WebSocket transport as an alternative to the worker relay's HTTP
  polling, for push instead of poll.
- Binary message payloads (`encrypt`/`decrypt` currently treat messages
  as UTF-8 text — base64 on the JS side first for binary data).
- Fix `internal/relay/proxy.Adapter.Send`'s signature so the proxy
  transport can be wired up the same way the worker one now is.
- `SafeMassage.sessions.fingerprint` only covers established sessions today
  (it reads the negotiated peer's identity key out of `st.Sessions`); a
  pre-handshake fingerprint straight off an offer/answer blob — the
  `offline accept`-time trust decision the CLI supports — would need its
  own entry point since there's no session to look one up on yet.
