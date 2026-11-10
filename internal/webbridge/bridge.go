// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

//go:build js && wasm

// Package webbridge exposes the messenger session manager to the browser as
// the `SafeMassageCore` JavaScript global.
//
// It is deliberately lean: no networking, no storage, no UI concerns. The
// web app moves bytes (fetch, IndexedDB); every cryptographic decision — key
// generation, the hybrid handshake, the ratchet, sealing local data,
// attachment encryption, login signatures — happens in here, in the same Go
// code the tests exercise natively. Private keys and the vault key never
// cross into JavaScript in the clear.
//
// Conventions:
//
//   - every call returns a plain object; failures are { error, code }
//   - binary values cross the boundary as standard base64 strings, except
//     attachments, which are Uint8Array to avoid a 33% copy
//   - anything containing secrets is returned sealed (see messenger.Vault)
//
// This is the surface of the web messenger. The older `SafeMassage` global
// (internal/wasmbridge, cmd/safemassage-wasm) remains the CLI-parity demo.
package webbridge

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"syscall/js"

	"github.com/AMISEF/safe-massage/internal/authproto"
	"github.com/AMISEF/safe-massage/internal/buildinfo"
	"github.com/AMISEF/safe-massage/internal/messenger"
)

// ProtocolVersion is the handshake/ratchet revision this build speaks.
const ProtocolVersion = 2

// bridge is the single in-memory session of the page.
type bridge struct {
	vault   *messenger.Vault
	account *messenger.Account
}

var st bridge

// Register installs the SafeMassageCore global.
func Register() {
	ns := js.Global().Get("Object").New()
	for name, fn := range map[string]func([]js.Value) (map[string]any, error){
		"version": version,

		"vaultCreate":           vaultCreate,
		"vaultUnlock":           vaultUnlock,
		"vaultChangePassphrase": vaultChangePassphrase,
		"vaultLock":             vaultLock,
		"seal":                  seal,
		"open":                  open,
		"tag":                   tag,

		"accountCreate": accountCreate,
		"accountLoad":   accountLoad,
		"accountExport": accountExport,
		"accountInfo":   accountInfo,
		"authSign":      authSign,
		"safetyNumber":  safetyNumber,
		"validPeerId":   validPeerID,

		"peerLoad":   peerLoad,
		"peerExport": peerExport,
		"peerDrop":   peerDrop,
		"peerStatus": peerStatus,

		"handshakeStart":  handshakeStart,
		"handshakeOffer":  handshakeOffer,
		"handshakeAnswer": handshakeAnswer,
		"encrypt":         encrypt,
		"decrypt":         decrypt,

		"blobEncrypt": blobEncrypt,
		"blobDecrypt": blobDecrypt,
	} {
		ns.Set(name, js.FuncOf(wrap(fn)))
	}
	js.Global().Set("SafeMassageCore", ns)
}

// ── plumbing ─────────────────────────────────────────────────────────────────

// codedError attaches a machine-readable code to an error for the JS side.
type codedError struct {
	code string
	err  error
}

func (e *codedError) Error() string { return e.err.Error() }
func (e *codedError) Unwrap() error { return e.err }

func coded(code string, err error) error { return &codedError{code: code, err: err} }

// errorCode maps the errors the web app branches on to stable codes.
func errorCode(err error) string {
	var ce *codedError
	switch {
	case errors.As(err, &ce):
		return ce.code
	case errors.Is(err, messenger.ErrNoSession):
		return "no_session"
	case errors.Is(err, messenger.ErrDuplicate):
		return "duplicate"
	case errors.Is(err, messenger.ErrUndecryptable):
		return "undecryptable"
	case errors.Is(err, messenger.ErrNoPending):
		return "no_pending"
	case errors.Is(err, messenger.ErrBadPeerID):
		return "bad_peer_id"
	case errors.Is(err, messenger.ErrVaultOpen):
		return "wrong_passphrase"
	case errors.Is(err, messenger.ErrBlob):
		return "bad_blob"
	}
	return "error"
}

// wrap adapts a bridge function to js.FuncOf: it converts the result to a
// JS object, turns errors into { error, code }, and — critically — recovers
// panics. An unrecovered panic in any callback kills the whole Go runtime,
// after which every later call from the page fails.
func wrap(fn func([]js.Value) (map[string]any, error)) func(js.Value, []js.Value) any {
	return func(_ js.Value, args []js.Value) (result any) {
		defer func() {
			if r := recover(); r != nil {
				result = toJS(map[string]any{"error": fmt.Sprintf("internal error: %v", r), "code": "internal"})
			}
		}()
		out, err := fn(args)
		if err != nil {
			failure := map[string]any{"error": err.Error(), "code": errorCode(err)}
			for k, v := range out { // context the caller may need, e.g. peerId
				failure[k] = v
			}
			return toJS(failure)
		}
		if out == nil {
			out = map[string]any{}
		}
		return toJS(out)
	}
}

// toJS converts a map to a JS object. Uint8Array values (attachments) are
// set directly; everything else goes through JSON.
func toJS(v map[string]any) js.Value {
	var binary map[string]js.Value
	for k, val := range v {
		if jv, ok := val.(js.Value); ok {
			if binary == nil {
				binary = make(map[string]js.Value)
			}
			binary[k] = jv
			delete(v, k)
		}
	}
	data, _ := json.Marshal(v)
	obj := js.Global().Get("JSON").Call("parse", string(data))
	for k, jv := range binary {
		obj.Set(k, jv)
	}
	return obj
}

func str(args []js.Value, i int) string {
	if i >= len(args) || args[i].Type() != js.TypeString {
		return ""
	}
	return args[i].String()
}

func b64(args []js.Value, i int) ([]byte, error) {
	out, err := base64.StdEncoding.DecodeString(str(args, i))
	if err != nil {
		return nil, fmt.Errorf("argument %d is not valid base64", i)
	}
	return out, nil
}

func enc(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// bytesArg copies a Uint8Array argument into Go memory.
func bytesArg(args []js.Value, i int) ([]byte, error) {
	if i >= len(args) || !args[i].InstanceOf(js.Global().Get("Uint8Array")) {
		return nil, fmt.Errorf("argument %d must be a Uint8Array", i)
	}
	out := make([]byte, args[i].Get("byteLength").Int())
	js.CopyBytesToGo(out, args[i])
	return out, nil
}

func bytesOut(b []byte) js.Value {
	arr := js.Global().Get("Uint8Array").New(len(b))
	js.CopyBytesToJS(arr, b)
	return arr
}

var (
	errLocked    = coded("vault_locked", errors.New("the vault is locked"))
	errNoAccount = coded("no_account", errors.New("no account is loaded"))
)

func needVault() (*messenger.Vault, error) {
	if st.vault == nil {
		return nil, errLocked
	}
	return st.vault, nil
}

func needAccount() (*messenger.Account, error) {
	if st.account == nil {
		return nil, errNoAccount
	}
	return st.account, nil
}

// ── version ──────────────────────────────────────────────────────────────────

func version([]js.Value) (map[string]any, error) {
	return map[string]any{"version": buildinfo.Version, "protocol": ProtocolVersion}, nil
}

// ── vault ────────────────────────────────────────────────────────────────────

// newKeySlot derives a wrapping key from the passphrase and wraps data with it.
func newKeySlot(passphrase string, data *messenger.Vault) (map[string]any, error) {
	params, err := messenger.DefaultKDFParams()
	if err != nil {
		return nil, err
	}
	kek, err := messenger.NewVault(passphrase, params)
	if err != nil {
		return nil, err
	}
	defer kek.Close()
	slot, err := data.Wrap(kek)
	if err != nil {
		return nil, err
	}
	return map[string]any{"kdf": params, "keySlot": enc(slot)}, nil
}

// vaultCreate(passphrase) -> { kdf, keySlot }
// Creates a new vault with a random data key and unlocks it. Persist the
// returned values; they are needed (with the passphrase) to unlock again.
func vaultCreate(args []js.Value) (map[string]any, error) {
	data, err := messenger.NewDataVault()
	if err != nil {
		return nil, err
	}
	out, err := newKeySlot(str(args, 0), data)
	if err != nil {
		return nil, err
	}
	st.vault, st.account = data, nil
	return out, nil
}

// vaultUnlock(passphrase, kdfJSON, keySlot) -> {}
func vaultUnlock(args []js.Value) (map[string]any, error) {
	var params messenger.KDFParams
	if err := json.Unmarshal([]byte(str(args, 1)), &params); err != nil {
		return nil, fmt.Errorf("parse key derivation parameters: %w", err)
	}
	slot, err := b64(args, 2)
	if err != nil {
		return nil, err
	}
	kek, err := messenger.NewVault(str(args, 0), params)
	if err != nil {
		return nil, err
	}
	defer kek.Close()
	data, err := messenger.Unwrap(kek, slot)
	if err != nil {
		return nil, err
	}
	st.vault, st.account = data, nil
	return nil, nil
}

// vaultChangePassphrase(newPassphrase) -> { kdf, keySlot }
// Re-wraps the data key; no stored record has to change.
func vaultChangePassphrase(args []js.Value) (map[string]any, error) {
	v, err := needVault()
	if err != nil {
		return nil, err
	}
	return newKeySlot(str(args, 0), v)
}

// vaultLock() -> {}  Erases the vault key and drops the loaded account.
func vaultLock([]js.Value) (map[string]any, error) {
	if st.vault != nil {
		st.vault.Close()
	}
	st.vault, st.account = nil, nil
	return nil, nil
}

// seal(label, text) -> { sealed }   For the app's own local records.
func seal(args []js.Value) (map[string]any, error) {
	v, err := needVault()
	if err != nil {
		return nil, err
	}
	sealed, err := v.Seal("app:"+str(args, 0), []byte(str(args, 1)))
	if err != nil {
		return nil, err
	}
	return map[string]any{"sealed": enc(sealed)}, nil
}

// open(label, sealed) -> { text }
func open(args []js.Value) (map[string]any, error) {
	v, err := needVault()
	if err != nil {
		return nil, err
	}
	sealed, err := b64(args, 1)
	if err != nil {
		return nil, err
	}
	plain, err := v.Open("app:"+str(args, 0), sealed)
	if err != nil {
		return nil, err
	}
	return map[string]any{"text": string(plain)}, nil
}

// tag(name) -> { tag }   Keyed digest for storage keys (see Vault.Tag).
func tag(args []js.Value) (map[string]any, error) {
	v, err := needVault()
	if err != nil {
		return nil, err
	}
	t, err := v.Tag(str(args, 0))
	if err != nil {
		return nil, err
	}
	return map[string]any{"tag": t}, nil
}

// ── account ──────────────────────────────────────────────────────────────────

const identityLabel = "identity"

func peerLabel(peerID string) string { return "peer:" + peerID }

// accountCreate() -> { id }   Generates a new hybrid identity.
func accountCreate([]js.Value) (map[string]any, error) {
	if _, err := needVault(); err != nil {
		return nil, err
	}
	account, err := messenger.NewAccount()
	if err != nil {
		return nil, err
	}
	st.account = account
	return map[string]any{"id": account.ID()}, nil
}

// accountExport() -> { sealed }   The identity, sealed under the vault key.
func accountExport([]js.Value) (map[string]any, error) {
	v, err := needVault()
	if err != nil {
		return nil, err
	}
	account, err := needAccount()
	if err != nil {
		return nil, err
	}
	plain, err := account.MarshalIdentity()
	if err != nil {
		return nil, err
	}
	sealed, err := v.Seal(identityLabel, plain)
	if err != nil {
		return nil, err
	}
	return map[string]any{"sealed": enc(sealed)}, nil
}

// accountLoad(sealed) -> { id }
func accountLoad(args []js.Value) (map[string]any, error) {
	v, err := needVault()
	if err != nil {
		return nil, err
	}
	sealed, err := b64(args, 0)
	if err != nil {
		return nil, err
	}
	plain, err := v.Open(identityLabel, sealed)
	if err != nil {
		return nil, err
	}
	account, err := messenger.LoadAccount(plain)
	if err != nil {
		return nil, err
	}
	st.account = account
	return map[string]any{"id": account.ID()}, nil
}

// accountInfo() -> { id, idPub, dilPub }   Public values only.
func accountInfo([]js.Value) (map[string]any, error) {
	account, err := needAccount()
	if err != nil {
		return nil, err
	}
	idPub, dilPub := account.PublicKeys()
	return map[string]any{"id": account.ID(), "idPub": enc(idPub), "dilPub": enc(dilPub)}, nil
}

// authSign(origin, challenge) -> { sigEd, sigDil }
// Signs a server login challenge. The signed message is built here from
// origin, the account's own ID and the challenge — the page cannot use this
// call to obtain a signature over arbitrary bytes.
func authSign(args []js.Value) (map[string]any, error) {
	account, err := needAccount()
	if err != nil {
		return nil, err
	}
	challenge, err := b64(args, 1)
	if err != nil {
		return nil, err
	}
	if len(challenge) != authproto.ChallengeSize {
		return nil, errors.New("challenge has the wrong size")
	}
	sigEd, sigDil := account.SignAuth(str(args, 0), challenge)
	return map[string]any{"sigEd": enc(sigEd), "sigDil": enc(sigDil)}, nil
}

// safetyNumber(peerId) -> { number }
func safetyNumber(args []js.Value) (map[string]any, error) {
	account, err := needAccount()
	if err != nil {
		return nil, err
	}
	number, err := messenger.SafetyNumber(account.ID(), str(args, 0))
	if err != nil {
		return nil, err
	}
	return map[string]any{"number": number}, nil
}

// validPeerId(id) -> { valid }
func validPeerID(args []js.Value) (map[string]any, error) {
	return map[string]any{"valid": authproto.ValidPeerID(str(args, 0))}, nil
}

// ── peers ────────────────────────────────────────────────────────────────────

// peerExport(peerId) -> { sealed }   sealed is null when nothing is held.
func peerExport(args []js.Value) (map[string]any, error) {
	v, err := needVault()
	if err != nil {
		return nil, err
	}
	account, err := needAccount()
	if err != nil {
		return nil, err
	}
	peerID := str(args, 0)
	plain, err := account.MarshalPeer(peerID)
	if err != nil {
		return nil, err
	}
	if plain == nil {
		return map[string]any{"sealed": nil}, nil
	}
	sealed, err := v.Seal(peerLabel(peerID), plain)
	if err != nil {
		return nil, err
	}
	return map[string]any{"sealed": enc(sealed)}, nil
}

// peerLoad(peerId, sealed) -> {}
func peerLoad(args []js.Value) (map[string]any, error) {
	v, err := needVault()
	if err != nil {
		return nil, err
	}
	account, err := needAccount()
	if err != nil {
		return nil, err
	}
	peerID := str(args, 0)
	sealed, err := b64(args, 1)
	if err != nil {
		return nil, err
	}
	plain, err := v.Open(peerLabel(peerID), sealed)
	if err != nil {
		return nil, err
	}
	return nil, account.LoadPeer(peerID, plain)
}

// peerDrop(peerId) -> {}
func peerDrop(args []js.Value) (map[string]any, error) {
	account, err := needAccount()
	if err != nil {
		return nil, err
	}
	account.DropPeer(str(args, 0))
	return nil, nil
}

// peerStatus(peerId) -> { established, pending, pendingSince, needsRekey, since, epoch }
func peerStatus(args []js.Value) (map[string]any, error) {
	account, err := needAccount()
	if err != nil {
		return nil, err
	}
	s := account.PeerStatus(str(args, 0))
	return map[string]any{
		"established":  s.Established,
		"pending":      s.Pending,
		"pendingSince": s.PendingSince,
		"needsRekey":   s.NeedsRekey,
		"since":        s.Since,
		"epoch":        s.Epoch,
	}, nil
}

// ── handshake & messages ─────────────────────────────────────────────────────

// handshakeStart(peerId) -> { offer }
func handshakeStart(args []js.Value) (map[string]any, error) {
	account, err := needAccount()
	if err != nil {
		return nil, err
	}
	offer, err := account.StartHandshake(str(args, 0))
	if err != nil {
		return nil, err
	}
	return map[string]any{"offer": enc(offer)}, nil
}

// handshakeOffer(offer) -> { peerId, answer?, ignored, reoffer? }
func handshakeOffer(args []js.Value) (map[string]any, error) {
	account, err := needAccount()
	if err != nil {
		return nil, err
	}
	wire, err := b64(args, 0)
	if err != nil {
		return nil, err
	}
	res, err := account.HandleOffer(wire)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"peerId": res.PeerID, "ignored": res.Ignored}
	if res.Answer != nil {
		out["answer"] = enc(res.Answer)
	}
	if res.Reoffer != nil {
		out["reoffer"] = enc(res.Reoffer)
	}
	return out, nil
}

// handshakeAnswer(answer) -> { peerId, confirm }
func handshakeAnswer(args []js.Value) (map[string]any, error) {
	account, err := needAccount()
	if err != nil {
		return nil, err
	}
	wire, err := b64(args, 0)
	if err != nil {
		return nil, err
	}
	res, err := account.HandleAnswer(wire)
	if err != nil {
		return nil, err
	}
	return map[string]any{"peerId": res.PeerID, "confirm": enc(res.Confirm)}, nil
}

// encrypt(peerId, text) -> { wire }
func encrypt(args []js.Value) (map[string]any, error) {
	account, err := needAccount()
	if err != nil {
		return nil, err
	}
	wire, err := account.Encrypt(str(args, 0), []byte(str(args, 1)))
	if err != nil {
		return nil, err
	}
	return map[string]any{"wire": enc(wire)}, nil
}

// decrypt(wire) -> { peerId, kind: "app" | "confirm", text, promoted }
// On failure the result still carries peerId (the unauthenticated sender
// named in the frame) when it could be read, so the app knows which
// conversation needs a new handshake.
func decrypt(args []js.Value) (map[string]any, error) {
	account, err := needAccount()
	if err != nil {
		return nil, err
	}
	wire, err := b64(args, 0)
	if err != nil {
		return nil, err
	}
	in, err := account.Decrypt(wire)
	if err != nil {
		return map[string]any{"peerId": messenger.ClaimedSender(wire)}, err
	}
	kind := "app"
	if in.Kind == messenger.KindConfirm {
		kind = "confirm"
	} else if in.Kind != messenger.KindApp {
		kind = "unknown"
	}
	return map[string]any{
		"peerId":   in.PeerID,
		"kind":     kind,
		"text":     string(in.Payload),
		"promoted": in.Promoted,
	}, nil
}

// ── attachments ──────────────────────────────────────────────────────────────

// blobEncrypt(Uint8Array) -> { key, data: Uint8Array }
func blobEncrypt(args []js.Value) (map[string]any, error) {
	plain, err := bytesArg(args, 0)
	if err != nil {
		return nil, err
	}
	key, blob, err := messenger.EncryptBlob(plain)
	if err != nil {
		return nil, err
	}
	return map[string]any{"key": enc(key), "data": bytesOut(blob)}, nil
}

// blobDecrypt(key, Uint8Array) -> { data: Uint8Array }
func blobDecrypt(args []js.Value) (map[string]any, error) {
	key, err := b64(args, 0)
	if err != nil {
		return nil, err
	}
	blob, err := bytesArg(args, 1)
	if err != nil {
		return nil, err
	}
	plain, err := messenger.DecryptBlob(key, blob)
	if err != nil {
		return nil, err
	}
	return map[string]any{"data": bytesOut(plain)}, nil
}
