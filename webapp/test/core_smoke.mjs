// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO
//
// Smoke test for the WebAssembly core, run under Node:
//
//   node webapp/test/core_smoke.mjs
//
// It loads two independent instances of messenger.wasm (two "devices"),
// and drives a full conversation through the same SafeMassageCore API the
// browser uses: vault, identity, login signature, hybrid handshake, ratchet
// messages, persistence round trips and attachment encryption.

import { readFile } from 'node:fs/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';
import assert from 'node:assert/strict';

const here = path.dirname(fileURLToPath(import.meta.url));
const wasmDir = path.join(here, '..', 'static', 'wasm');

// wasm_exec.js is a classic script that defines globalThis.Go.
await import(pathToFileURL(path.join(wasmDir, 'wasm_exec.js')).href);
const wasmBytes = await readFile(path.join(wasmDir, 'messenger.wasm'));

async function boot() {
  const go = new globalThis.Go();
  const ready = new Promise((resolve) => { globalThis.__safeMassageCoreReady = resolve; });
  const { instance } = await WebAssembly.instantiate(wasmBytes, go.importObject);
  go.run(instance);
  await ready;
  const core = globalThis.SafeMassageCore;
  delete globalThis.SafeMassageCore;
  // Every call returns { error, code } on failure: turn that into a throw.
  return new Proxy(core, {
    get: (target, name) => typeof target[name] !== 'function' ? undefined : (...args) => {
      const out = target[name](...args);
      if (out && out.error) {
        throw Object.assign(new Error(`${String(name)}: ${out.error}`), { code: out.code, detail: out });
      }
      return out;
    },
  });
}

const alice = await boot();
const bob = await boot();

// ── vault ───────────────────────────────────────────────────────────────────
let t = performance.now();
const vaultA = alice.vaultCreate('alice passphrase');
console.log(`argon2id unlock cost: ${Math.round(performance.now() - t)} ms`);
bob.vaultCreate('bob passphrase');

assert.throws(() => alice.vaultUnlock('wrong', JSON.stringify(vaultA.kdf), vaultA.keySlot),
  (e) => e.code === 'wrong_passphrase');

// ── identity ────────────────────────────────────────────────────────────────
const a = alice.accountCreate();
const b = bob.accountCreate();
assert.equal(alice.validPeerId(a.id).valid, true);
assert.equal(alice.validPeerId('nope').valid, false);

// Lock, unlock and reload the identity from its sealed form.
const sealedIdentity = alice.accountExport().sealed;
alice.vaultLock();
assert.throws(() => alice.accountInfo(), (e) => e.code === 'no_account');
alice.vaultUnlock('alice passphrase', JSON.stringify(vaultA.kdf), vaultA.keySlot);
assert.equal(alice.accountLoad(sealedIdentity).id, a.id);

// Changing the passphrase re-wraps the key; old records still open.
const rewrapped = alice.vaultChangePassphrase('new passphrase');
alice.vaultLock();
alice.vaultUnlock('new passphrase', JSON.stringify(rewrapped.kdf), rewrapped.keySlot);
assert.equal(alice.accountLoad(sealedIdentity).id, a.id);

// ── login signature ─────────────────────────────────────────────────────────
const challenge = Buffer.alloc(32, 7).toString('base64');
const sig = alice.authSign('https://chat.example', challenge);
assert.equal(Buffer.from(sig.sigEd, 'base64').length, 64);
assert.equal(Buffer.from(sig.sigDil, 'base64').length, 3293);

// ── handshake ───────────────────────────────────────────────────────────────
t = performance.now();
const offer = alice.handshakeStart(b.id).offer;
const accepted = bob.handshakeOffer(offer);
assert.equal(accepted.peerId, a.id);
const finished = alice.handshakeAnswer(accepted.answer);
console.log(`hybrid handshake (3 steps): ${Math.round(performance.now() - t)} ms`);
assert.equal(bob.decrypt(finished.confirm).kind, 'confirm');
assert.equal(alice.safetyNumber(b.id).number, bob.safetyNumber(a.id).number);

// ── messages, with a persistence round trip on both sides ───────────────────
const reload = (core, peerId) => {
  const { sealed } = core.peerExport(peerId);
  core.peerDrop(peerId);
  core.peerLoad(peerId, sealed);
};
for (let i = 0; i < 3; i++) {
  const text = `سلام ${i} — hello ${i}`;
  const wire = alice.encrypt(b.id, text).wire;
  reload(alice, b.id);
  const got = bob.decrypt(wire);
  assert.deepEqual([got.peerId, got.kind, got.text], [a.id, 'app', text]);
  reload(bob, a.id);
  assert.equal(alice.decrypt(bob.encrypt(a.id, 'pong').wire).text, 'pong');
}

// A replay is reported as a duplicate, and names the sender.
const once = alice.encrypt(b.id, 'once').wire;
bob.decrypt(once);
assert.throws(() => bob.decrypt(once), (e) => e.code === 'duplicate' && e.detail.peerId === a.id);

// Sending to a stranger needs a handshake first.
const stranger = (await boot());
stranger.vaultCreate('x');
const s = stranger.accountCreate();
assert.throws(() => alice.encrypt(s.id, 'hi'), (e) => e.code === 'no_session');

// ── local sealing ───────────────────────────────────────────────────────────
const sealed = alice.seal('msg:1', 'history entry').sealed;
assert.equal(alice.open('msg:1', sealed).text, 'history entry');
assert.throws(() => alice.open('msg:2', sealed), (e) => e.code === 'wrong_passphrase');

// ── attachments ─────────────────────────────────────────────────────────────
const file = new Uint8Array(200_000).map((_, i) => i % 251);
const blob = alice.blobEncrypt(file);
assert.ok(blob.data instanceof Uint8Array && blob.data.length > file.length);
assert.deepEqual(bob.blobDecrypt(blob.key, blob.data).data, file);
blob.data[100] ^= 1;
assert.throws(() => bob.blobDecrypt(blob.key, blob.data), (e) => e.code === 'bad_blob');

console.log(`core ${alice.version().version}, protocol v${alice.version().protocol}: all checks passed`);
process.exit(0);
