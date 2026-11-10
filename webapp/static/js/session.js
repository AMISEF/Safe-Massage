// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO
//
// Account life cycle on this device: create, unlock, sign in to the
// server, back up, restore, lock and erase.
//
// The vault header is the only unsealed record:
//
//   { v, id, kdf, keySlot, account }
//
// kdf and keySlot let the core turn the passphrase back into the data key;
// account is the identity sealed under that key; id is the public peer ID
// (shown on the unlock screen, and public anyway).

import { core } from './core.js';
import { raw, vault } from './db.js';
import { api, setToken, onAuthLost } from './api.js';
import { S } from './engine.js';

const HEADER = 'vault';
const BACKUP_FORMAT = 'safemassage-backup';

export async function header() {
  return raw.get(HEADER);
}

/** Creates the vault and a fresh identity. Returns the peer ID. */
export async function createLocal(passphrase) {
  const { kdf, keySlot } = core.vaultCreate(passphrase);
  const { id } = core.accountCreate();
  const { sealed } = core.accountExport();
  await raw.put(HEADER, { v: 1, id, kdf, keySlot, account: sealed });
  return id;
}

/** Unlocks the vault and loads the identity. Throws code wrong_passphrase. */
export async function unlock(passphrase) {
  const h = await header();
  core.vaultUnlock(passphrase, JSON.stringify(h.kdf), h.keySlot);
  core.accountLoad(h.account);
  return h.id;
}

export function lock() {
  try { core.vaultLock(); } catch { /* already locked */ }
}

export async function changePassphrase(newPassphrase) {
  const h = await header();
  const { kdf, keySlot } = core.vaultChangePassphrase(newPassphrase);
  await raw.put(HEADER, { ...h, kdf, keySlot });
}

// ── server session ───────────────────────────────────────────────────────────

async function proof() {
  const info = core.accountInfo();
  const { challenge } = await api.challenge(info.id);
  const { sigEd, sigDil } = core.authSign(location.origin, challenge);
  return {
    peerId: info.id, origin: location.origin,
    identityPub: info.idPub, dilithiumPub: info.dilPub,
    challenge, sigEd, sigDil,
  };
}

async function adopt(res) {
  setToken(res.token);
  S.me = res.user;
  await vault.put('token', { token: res.token, expiresAt: res.expiresAt });
  return res.user;
}

export async function register({ username, displayName, invite }) {
  const p = await proof();
  return adopt(await api.register({ ...p, username, displayName, invite: invite || '' }));
}

export async function login() {
  return adopt(await api.login(await proof()));
}

/**
 * Restores the saved token if it is still valid, otherwise signs in again.
 * Either way the server is asked who we are, so S.me is fresh.
 */
export async function resume() {
  const saved = await vault.get('token');
  if (saved && saved.expiresAt * 1000 > Date.now() + 60_000) {
    setToken(saved.token);
    try {
      S.me = await api.me();
      return S.me;
    } catch (e) {
      if (e.status !== 401) throw e;
    }
  }
  return login();
}

// Re-sign in transparently when a token expires or is revoked.
let relogin = null;
onAuthLost(() => {
  relogin ??= login().then(() => true, () => false).finally(() => { relogin = null; });
  return relogin;
});

// ── backup ───────────────────────────────────────────────────────────────────

/**
 * The backup holds the vault header (so the same passphrase opens it) and
 * the contact list, both already sealed. Messages and ratchet state are not
 * in it: a restored device starts fresh sessions, which the engine repairs
 * automatically on first contact.
 */
export async function exportBackup() {
  const h = await header();
  return {
    format: BACKUP_FORMAT,
    v: 1,
    id: h.id,
    created: new Date().toISOString(),
    kdf: h.kdf,
    keySlot: h.keySlot,
    account: h.account,
    contacts: (await raw.get('contacts')) || null,
    settings: (await raw.get('settings')) || null,
  };
}

export function parseBackup(text) {
  let b;
  try { b = JSON.parse(text); } catch { return null; }
  if (!b || b.format !== BACKUP_FORMAT || b.v !== 1 || typeof b.keySlot !== 'string' || typeof b.account !== 'string' || !b.kdf) return null;
  return b;
}

/** Opens a backup with its passphrase and installs it as this device's vault. */
export async function restoreBackup(b, passphrase) {
  core.vaultUnlock(passphrase, JSON.stringify(b.kdf), b.keySlot);
  const { id } = core.accountLoad(b.account);
  await raw.put(HEADER, { v: 1, id, kdf: b.kdf, keySlot: b.keySlot, account: b.account });
  // Contacts and settings are sealed under the same data key, with the
  // same record labels, so they open as they are.
  if (b.contacts) await raw.put('contacts', b.contacts);
  if (b.settings) await raw.put('settings', b.settings);
  return id;
}

export async function eraseDevice() {
  lock();
  await raw.wipe();
  localStorage.removeItem('sm.theme');
}
