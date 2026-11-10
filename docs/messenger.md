# The Safe Massage messenger

The messenger turns the Safe Massage protocol engine into a web application
people can use like any chat app: open a site, create an account, find
someone by username, talk. Everything cryptographic happens in the browser,
in the same Go code as the CLI, compiled to WebAssembly. The server stores
and forwards ciphertext and never holds a key that opens it.

```
browser                                         server (cmd/safemassage-server)
┌────────────────────────────────────────┐      ┌───────────────────────────────┐
│ webapp/static   UI, IndexedDB, fetch   │      │ internal/server               │
│        │                               │ HTTPS│   accounts (public keys,      │
│        ▼                               │◄────►│   username, name)             │
│ messenger.wasm  (cmd/messenger-wasm)   │      │   mailboxes of opaque         │
│   internal/webbridge   JS boundary     │      │   envelopes, attachments      │
│   internal/messenger   sessions, vault │      │   long-poll delivery          │
│   core, crypto         the protocol    │      │ internal/server/store (bbolt) │
└────────────────────────────────────────┘      └───────────────────────────────┘
```

## Running it locally

```bash
scripts/build.sh                       # Windows: .\scripts\build.ps1
./dist/safemassage-server              # http://localhost:8080
```

During development, serve the web app from disk so edits show on reload:

```bash
go run ./cmd/safemassage-server -web webapp/static -data ./data
```

To try a conversation on one computer, open the app at
`http://localhost:8080` in one window and `http://127.0.0.1:8080` in another:
they are different origins, so each gets its own account and storage.

## Accounts and login

There are no passwords on the server. An account is the identity key pair
the browser generates (Ed25519 + ML-DSA-65/Dilithium3); the peer ID is
`base58(Ed25519 public ‖ SHA3-256(Dilithium public))`.

Login (`internal/authproto`):

1. the client asks for a challenge for its peer ID
   (`POST /api/v1/auth/challenge`; the answer is the same for registered and
   unknown IDs, so it cannot be used to probe the directory);
2. it signs `"SafeMassage-Auth-v1" ‖ origin ‖ peerID ‖ challenge`, every field
   length-prefixed, with **both** keys;
3. the server checks that the public keys derive the peer ID, that the
   challenge is its own (HMAC, 2-minute expiry, bound to the peer ID) and that
   both signatures verify, then issues a bearer token (HMAC, 30 days).

Binding the origin means a signature collected by a look-alike site is
useless here. "Sign out everywhere else" bumps a per-account counter that
every token carries, invalidating all older tokens.

## Sessions (internal/messenger)

`core` runs one handshake and one ratchet. The session manager runs them over
the lifetime of a conversation:

| Situation | What happens |
|-----------|--------------|
| First message to someone | The message waits in the outbox; an offer is sent. When the answer arrives the initiator sends a *confirm* and the queued messages. |
| Both sides offer at once | The lower peer ID's offer wins on both sides; the other side drops its own offer. They converge without another round trip. |
| Periodic re-key | After 7 days or 2 000 messages a fresh hybrid handshake replaces the session. The responder keeps sending on the old session until the confirm proves the new one works. Frames still in flight on the old session still open. |
| A message no session can open | Usually one side restored a backup or lost its data. The receiver starts a new handshake automatically (at most once a minute per peer). |
| Replays | Old offers, answers and messages are recognised and dropped without touching state. |

Why the re-key matters for post-quantum security: the Double Ratchet heals
with X25519 only. Against an attacker who can break elliptic curves, its
"break-in recovery" does not hold. Replacing the session with a new
ML-KEM-768 + X25519 handshake on a schedule does: afterwards every key in use
again depends on a Kyber secret that attacker never saw.

Plaintext inside the ratchet is framed as `kind ‖ payload ‖ 0x80 ‖ 0x00…` and
padded to a multiple of 256 bytes, so the server sees a size bucket, not the
length of each message. The kind (application data or handshake confirm)
travels inside the ciphertext.

Application payloads are small JSON objects: `text`, `file` (attachment
metadata and key) and `rcpt` (delivered/read receipts).

## Protocol changes in this version (protocol v2)

These change the wire behaviour of the handshake, so v1 and v2 peers cannot
complete a handshake with each other.

- **The answer signs the KEM ciphertext.** Previously an attacker able to
  break X25519 could replace the ML-KEM ciphertext in an answer with one of
  their own; the responder's signatures still verified and the initiator ended
  up sharing keys with the attacker. Both signatures now cover the ciphertext.
- **Signed messages are domain-separated and length-prefixed**, and carry the
  role (offer or answer).
- **The transcript binds everything**: both parties' Dilithium keys, the
  offer ID and the KEM ciphertext, not only the X25519 and Kyber keys.
- **Answers are bound to their offer and to the addressed peer.** An answer
  for a different offer, or signed by anyone but the peer the offer was sent
  to, is refused and does not consume the pending state.
- **Failed decryption leaves the session unchanged.** Before, a single
  replayed frame from an earlier ratchet epoch re-keyed the receive chain and
  broke the session permanently.
- **The DH ratchet survives persistence.** The flag that schedules the next
  ratchet step was not serialised, so any runtime that saved and reloaded the
  session (all of them) stopped rotating DH keys after the first reload.
- **Secrets are erased**: one-time X25519/Kyber private keys after the
  handshake (forward secrecy against later device compromise), and sessions no
  longer keep copies of the long-term signing keys.
- **Input validation**: every public key and ciphertext must have its exact
  size; low-order X25519 points abort; a frame more than 1 000 messages ahead
  is refused before any key is derived.

`core/engine_test.go` has a test for each of these.

## Data on the device

| Record | Stored as |
|--------|-----------|
| Vault header: Argon2id parameters, the wrapped data key, the sealed identity, the peer ID | plain (needed to unlock) |
| Settings, token, contacts, conversation list, sync position | sealed |
| Ratchet state per peer (`p:<tag>`) | sealed |
| Messages (`m:<tag>:<time>:<id>`) | sealed |
| Outbox (`o:…`) | sealed |

*Sealed* is XChaCha20-Poly1305 under a random 256-bit data key, with the
record's key as associated data, so a record cannot be moved to another slot.
The data key is wrapped by a key derived from the passphrase with Argon2id
(64 MiB, 3 passes). Changing the passphrase re-wraps 32 bytes. `<tag>` is a
keyed hash of the peer ID, so the database lists conversations without naming
who they are with. Timestamps in message keys are visible to someone with the
database file.

The backup file contains the vault header and the sealed contact list. It
needs the passphrase to open. It does not contain messages or ratchet state:
a restored device starts new sessions, which the repair path handles.

## Attachments

The sender encrypts the file under a fresh key (XChaCha20-Poly1305 in 64 KiB
chunks; each chunk's nonce carries its index and a final flag, so chunks can
be neither reordered nor truncated), uploads the ciphertext, and sends the
blob ID and key inside a ratchet message. The server keeps an opaque blob for
30 days. Images are decrypted and shown in the browser; other files download.

## What the server can and cannot see

It cannot read messages, attachments, names in the conversation list, or
receipts, and it cannot impersonate a user to another user without the
safety numbers changing.

It does see metadata: which account sends to which, when, the size bucket of
each envelope, whether an envelope is a handshake or a message, attachment
sizes, usernames and display names, and (while a client is connected, unless
the user turns it off) online status and typing signals. The server's logs
record only the route, status and duration of each request, not addresses or
account IDs.

## Verifying a contact

The details panel shows a 60-digit safety number computed from both peer IDs.
If it matches on both screens, the keys belong to the people you think, and
neither the server nor anyone else is sitting in the middle. A peer ID
commits to both public keys, so the number cannot change without the ID
changing: a different number always means a different account.

## Limits of this version

- One device per account. A second tab or device displaces the first. Using
  the account on another device means restoring the backup there.
- No group chats in the web app yet (the protocol's fan-out groups exist in
  the CLI).
- The browser holds the keys while the app is unlocked; a compromised browser
  or a malicious extension can read them. The page loads no third-party code
  and the CSP enforces that.
- The server delivers the JavaScript and WebAssembly that do the encryption.
  A malicious server operator could ship modified code. This is true of every
  web-based end-to-end encrypted messenger; native apps or a pinned build are
  the remedy.
- Blocking is enforced on the blocking user's device: the server still
  delivers a blocked account's envelopes, and the client discards them.
- A mailbox holds at most 5 000 envelopes. One account is rate-limited to
  about one envelope a second towards any single recipient, but several
  accounts together can still fill a mailbox; undelivered envelopes expire
  after 30 days.
- Deleting an account removes its profile and mailbox at once; attachments
  it uploaded stay (as ciphertext) until they expire.
- The protocol has not been audited.
