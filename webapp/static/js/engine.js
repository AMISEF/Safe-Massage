// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO
//
// The messaging engine: it drives the core's session manager against the
// server and keeps the encrypted local store in step.
//
//   sync loop   long-polls the server, hands each envelope to handle(),
//               acknowledges only after the result is persisted
//   outbox      every outgoing envelope is written to the store first and
//               sent from there, so nothing is lost to a closed tab or a
//               dropped connection; retries reuse the same envelope ID and
//               the server de-duplicates them
//   repair      a message that no session can open triggers a fresh
//               handshake, which is how two sides that drifted apart (one
//               restored a backup) recover without anyone doing anything
//
// Every step that changes ratchet state runs through one serial lock and
// persists the peer's state before anything leaves the device.

import { core } from './core.js';
import { raw, vault } from './db.js';
import { api, ApiError, ENVELOPE } from './api.js';
import { randomB64, randomId, serial, sleep } from './util.js';

const lock = serial();

// ── state ────────────────────────────────────────────────────────────────────

export const S = {
  me: null,            // { id, username, displayName, sharePresence }
  settings: { receipts: true, typing: true, notify: false, theme: 'system', autoLock: 30 },
  contacts: new Map(), // id → { id, username, displayName, isContact, verified, blocked, addedAt }
  convs: new Map(),    // id → { peerId, lastText, lastKind, lastDir, lastTs, unread, note }
  typing: new Map(),   // id → until (ms)
  online: new Map(),   // id → bool
  active: null,        // the open conversation
  connected: true,
};

const listeners = new Map();
export function on(event, fn) {
  if (!listeners.has(event)) listeners.set(event, new Set());
  listeners.get(event).add(fn);
  return () => listeners.get(event).delete(fn);
}
export function emit(event, detail) {
  for (const fn of listeners.get(event) || []) {
    try { fn(detail); } catch (e) { console.error(e); }
  }
}

const tags = new Map();
function tagOf(peerId) {
  let tg = tags.get(peerId);
  if (!tg) {
    tg = core.tag(peerId).tag;
    tags.set(peerId, tg);
  }
  return tg;
}

const msgPrefix = (peerId) => 'm:' + tagOf(peerId) + ':';
const msgKey = (peerId, ts, id) => msgPrefix(peerId) + String(ts).padStart(13, '0') + ':' + id;

// ── persistence ──────────────────────────────────────────────────────────────

export async function loadAll() {
  S.settings = { ...S.settings, ...((await vault.get('settings')) || {}) };
  for (const c of (await vault.get('contacts')) || []) S.contacts.set(c.id, c);
  for (const c of (await vault.get('convs')) || []) S.convs.set(c.peerId, c);
  const sync = await vault.get('sync');
  ack = sync?.ack || 0;
  for (const id of S.contacts.keys()) {
    const sealed = await raw.get('p:' + tagOf(id));
    if (!sealed) continue;
    try { core.peerLoad(id, sealed); } catch (e) { console.warn('peer state unreadable', e); }
  }
}

async function persistPeer(peerId) {
  const { sealed } = core.peerExport(peerId);
  const key = 'p:' + tagOf(peerId);
  if (sealed) await raw.put(key, sealed);
  else await raw.del(key);
}

export const saveContacts = () => vault.put('contacts', [...S.contacts.values()]);
export const saveConvs = () => vault.put('convs', [...S.convs.values()]);
export const saveSettings = () => vault.put('settings', S.settings);

export async function loadMessages(peerId, limit = 80, beforeKey) {
  return vault.tail(msgPrefix(peerId), limit, beforeKey);
}

async function findMessageKey(peerId, id) {
  const keys = await raw.keys(msgPrefix(peerId));
  for (let i = keys.length - 1; i >= 0; i--) if (keys[i].endsWith(':' + id)) return keys[i];
  return null;
}

const STATUS_RANK = { queued: 0, sending: 1, failed: 1, sent: 2, delivered: 3, read: 4 };

async function setStatus(peerId, id, status) {
  const key = await findMessageKey(peerId, id);
  if (!key) return;
  const msg = await vault.get(key);
  if (!msg || msg.dir !== 'out') return;
  if (status !== 'failed' && (STATUS_RANK[status] ?? 0) <= (STATUS_RANK[msg.status] ?? 0) && msg.status !== 'failed') return;
  msg.status = status;
  await vault.put(key, msg);
  emit('message', { peerId, key, msg, update: true });
}

async function storeMessage(peerId, msg) {
  const key = msgKey(peerId, msg.ts, msg.id);
  await vault.put(key, msg);
  const conv = S.convs.get(peerId) || { peerId, unread: 0 };
  if (!conv.lastTs || msg.ts >= conv.lastTs) {
    conv.lastTs = msg.ts;
    conv.lastDir = msg.dir;
    conv.lastKind = msg.kind;
    conv.lastText = msg.kind === 'file' ? msg.file?.name || '' : (msg.text || '').slice(0, 120);
  }
  if (msg.dir === 'in' && !(S.active === peerId && document.visibilityState === 'visible')) {
    conv.unread = (conv.unread || 0) + 1;
  }
  S.convs.set(peerId, conv);
  await saveConvs();
  emit('message', { peerId, key, msg });
  emit('convs');
  return key;
}

export async function clearHistory(peerId) {
  await raw.delPrefix(msgPrefix(peerId));
  const conv = S.convs.get(peerId);
  if (conv) {
    Object.assign(conv, { lastText: '', lastKind: null, lastDir: null, unread: 0 });
    await saveConvs();
  }
  emit('history-cleared', { peerId });
  emit('convs');
}

// ── contacts ─────────────────────────────────────────────────────────────────

/** Makes sure we know who a peer ID is (name, username) before showing it. */
export async function ensureContact(peerId, { asContact = false } = {}) {
  let c = S.contacts.get(peerId);
  if (!c) {
    c = { id: peerId, username: '', displayName: '', isContact: asContact, verified: false, blocked: false, addedAt: Date.now() };
    S.contacts.set(peerId, c);
  } else if (asContact && !c.isContact) {
    c.isContact = true;
  }
  if (!c.username) await refreshProfile(peerId);
  await saveContacts();
  emit('contacts');
  return c;
}

export async function refreshProfile(peerId) {
  const c = S.contacts.get(peerId);
  if (!c) return;
  try {
    const u = await api.userById(peerId);
    if (u.username !== c.username || u.displayName !== c.displayName) {
      c.username = u.username;
      c.displayName = u.displayName;
      c.gone = false;
      await saveContacts();
      emit('contacts');
    }
  } catch (e) {
    if (e.status === 404 && !c.gone) {
      c.gone = true; // the account was deleted on the server
      await saveContacts();
      emit('contacts');
    }
  }
}

export async function updateContact(peerId, patch) {
  const c = S.contacts.get(peerId);
  if (!c) return;
  Object.assign(c, patch);
  await saveContacts();
  emit('contacts');
}

export async function forgetPeer(peerId) {
  await lock(async () => {
    core.peerDrop(peerId);
    await persistPeer(peerId);
  });
  await raw.delPrefix(msgPrefix(peerId));
  S.convs.delete(peerId);
  S.contacts.delete(peerId);
  for (const [key, item] of await vault.entries('o:')) if (item.peerId === peerId) await vault.del(key);
  await Promise.all([saveConvs(), saveContacts()]);
  emit('convs');
  emit('contacts');
}

export const displayName = (peerId) => {
  const c = S.contacts.get(peerId);
  return c?.displayName || (c?.username ? '@' + c.username : peerId.slice(0, 8) + '…');
};

// ── outbox ───────────────────────────────────────────────────────────────────

const outKey = () => 'o:' + String(Date.now()).padStart(13, '0') + ':' + randomId(4);

/** Queue an envelope the core already produced (offer, answer, confirm). */
async function queueRaw(peerId, type, wire) {
  await vault.put(outKey(), { peerId, type, wire, envId: randomB64(16) });
}

/** Queue an application payload; it is encrypted once a session exists. */
async function queueApp(peerId, payload, msgId) {
  await vault.put(outKey(), { peerId, payload: JSON.stringify(payload), envId: randomB64(16), msgId });
}

let flushing = false;
let flushAgain = false;
let retryTimer = null;

export function flush() {
  if (flushing) { flushAgain = true; return; }
  flushing = true;
  (async () => {
    try {
      do {
        flushAgain = false;
        await flushOnce();
      } while (flushAgain);
    } catch (e) {
      console.warn('flush', e);
    } finally {
      flushing = false;
    }
  })();
}

function scheduleRetry(ms = 5000) {
  clearTimeout(retryTimer);
  retryTimer = setTimeout(flush, ms);
}

async function flushOnce() {
  const items = await vault.entries('o:');
  // Handshake envelopes first: an answer must reach the peer before the
  // messages encrypted on the session it creates.
  items.sort(([ka, a], [kb, b]) => (!!a.payload - !!b.payload) || (ka < kb ? -1 : 1));
  const waiting = new Set(); // peers whose app messages wait for a session

  for (const [key, item] of items) {
    if (S.contacts.get(item.peerId)?.blocked) { await vault.del(key); continue; }

    if (!item.wire) {
      if (waiting.has(item.peerId)) continue;
      const ready = await lock(async () => {
        const st = core.peerStatus(item.peerId);
        if (!st.established) return false;
        item.wire = core.encrypt(item.peerId, item.payload).wire;
        item.type = ENVELOPE.message;
        delete item.payload;
        // Ratchet state first, then the frame that depends on it.
        await persistPeer(item.peerId);
        await vault.put(key, item);
        return true;
      });
      if (!ready) {
        waiting.add(item.peerId);
        await ensureSession(item.peerId);
        continue;
      }
      if (item.msgId) await setStatus(item.peerId, item.msgId, 'sending');
    }

    try {
      await api.send(item.peerId, item.type, item.envId, item.wire);
    } catch (e) {
      if (e instanceof ApiError && e.status >= 400 && e.status < 500 && e.status !== 408 && e.status !== 429) {
        // Permanent: unknown recipient, too large, malformed.
        await vault.del(key);
        if (item.msgId) await setStatus(item.peerId, item.msgId, 'failed');
        continue;
      }
      // Transient (offline, rate limited, mailbox full): keep it and retry.
      scheduleRetry(e.status === 429 ? 15000 : 5000);
      return;
    }
    await vault.del(key);
    if (item.msgId) await setStatus(item.peerId, item.msgId, 'sent');
  }
  if (waiting.size) scheduleRetry(30000);
}

// ── handshakes ───────────────────────────────────────────────────────────────

// An unanswered offer is re-sent only after this long. The server stores
// offers until the peer comes online, so a peer that is away for a week
// does not need one every minute.
const REOFFER_AFTER = 6 * 3600;
const REPAIR_THROTTLE = 60_000;
const lastRepair = new Map();

// startHandshake must run under the lock (the caller holds it).
async function startHandshake(peerId, force) {
  const st = core.peerStatus(peerId);
  if (st.established && !force) return;
  const now = Date.now() / 1000;
  if (st.pending && now - st.pendingSince < (force ? 60 : REOFFER_AFTER)) return;
  const { offer } = core.handshakeStart(peerId);
  await persistPeer(peerId);
  await queueRaw(peerId, ENVELOPE.offer, offer);
  flushAgain = true;
}

async function ensureSession(peerId, { force = false } = {}) {
  await lock(() => startHandshake(peerId, force));
  if (!flushing) flush();
}

/** Start a fresh hybrid handshake with peerId (manual "renew session"). */
export function renewSession(peerId) {
  return ensureSession(peerId, { force: true });
}

async function repair(peerId) {
  const last = lastRepair.get(peerId) || 0;
  if (Date.now() - last < REPAIR_THROTTLE) return;
  lastRepair.set(peerId, Date.now());
  await startHandshake(peerId, true); // called from handle(), under the lock
  const conv = S.convs.get(peerId) || { peerId, unread: 0 };
  conv.note = 'undecryptable';
  S.convs.set(peerId, conv);
  await saveConvs();
  emit('convs');
}

// Under the lock (called from handle()).
async function checkRekey(peerId) {
  if (core.peerStatus(peerId).needsRekey) await startHandshake(peerId, true);
}

// ── sending ──────────────────────────────────────────────────────────────────

const MAX_TEXT = 8000;

export async function sendText(peerId, text) {
  text = text.replace(/\s+$/u, '');
  if (!text) return;
  if (text.length > MAX_TEXT) text = text.slice(0, MAX_TEXT);
  const id = randomId(12);
  const ts = Date.now();
  await ensureContact(peerId, { asContact: true });
  await storeMessage(peerId, { id, dir: 'out', kind: 'text', text, ts, status: 'queued' });
  await queueApp(peerId, { t: 'text', id, body: text, ts }, id);
  flush();
}

export async function sendFile(peerId, file, maxBytes) {
  if (file.size > maxBytes - 4096) throw Object.assign(new Error('too large'), { code: 'too_large' });
  const id = randomId(12);
  const ts = Date.now();
  const meta = { name: file.name.slice(0, 200), mime: (file.type || 'application/octet-stream').slice(0, 100), size: file.size };
  await ensureContact(peerId, { asContact: true });
  const msgKeyStr = await storeMessage(peerId, { id, dir: 'out', kind: 'file', file: meta, ts, status: 'sending' });

  const plain = new Uint8Array(await file.arrayBuffer());
  const { key, data } = core.blobEncrypt(plain);
  let up;
  try {
    up = await api.uploadBlob(data);
  } catch (e) {
    await setStatus(peerId, id, 'failed');
    throw e;
  }
  meta.blob = up.id;
  meta.key = key;
  const msg = await vault.get(msgKeyStr);
  msg.file = meta;
  await vault.put(msgKeyStr, msg);
  cacheBlob(up.id, new Blob([plain], { type: meta.mime }));
  emit('message', { peerId, key: msgKeyStr, msg, update: true });

  await queueApp(peerId, { t: 'file', id, ts, ...meta }, id);
  flush();
}

/** Retry a failed message: re-queue its payload. */
export async function retry(peerId, key) {
  const msg = await vault.get(key);
  if (!msg || msg.status !== 'failed') return;
  if (msg.kind === 'text') {
    await queueApp(peerId, { t: 'text', id: msg.id, body: msg.text, ts: msg.ts }, msg.id);
  } else if (msg.file?.blob) {
    await queueApp(peerId, { t: 'file', id: msg.id, ts: msg.ts, ...msg.file }, msg.id);
  } else {
    return;
  }
  msg.status = 'queued';
  await vault.put(key, msg);
  emit('message', { peerId, key, msg, update: true });
  flush();
}

const receiptQueue = new Map(); // peerId → { d: Set, r: Set }
let receiptTimer = null;

function queueReceipt(peerId, kind, id) {
  if (!receiptQueue.has(peerId)) receiptQueue.set(peerId, { d: new Set(), r: new Set() });
  receiptQueue.get(peerId)[kind].add(id);
  clearTimeout(receiptTimer);
  receiptTimer = setTimeout(async () => {
    const batch = [...receiptQueue];
    receiptQueue.clear();
    for (const [p, q] of batch) {
      if (q.d.size) await queueApp(p, { t: 'rcpt', s: 'd', ids: [...q.d].slice(0, 200) });
      if (q.r.size) await queueApp(p, { t: 'rcpt', s: 'r', ids: [...q.r].slice(0, 200) });
    }
    flush();
  }, 400);
}

/** Mark a conversation read and, if allowed, tell the sender. */
export async function markRead(peerId) {
  const conv = S.convs.get(peerId);
  if (!conv?.unread && !conv?.pendingRead?.length) return;
  const ids = conv.pendingRead || [];
  conv.unread = 0;
  conv.pendingRead = [];
  await saveConvs();
  emit('convs');
  if (S.settings.receipts) for (const id of ids) queueReceipt(peerId, 'r', id);
}

let lastTyping = 0;
export function typing(peerId) {
  if (!S.settings.typing || !S.connected) return;
  const now = Date.now();
  if (now - lastTyping < 4000) return;
  lastTyping = now;
  api.signal(peerId, 'typing').catch(() => {});
}

// ── receiving ────────────────────────────────────────────────────────────────

let ack = 0;

async function handle(env) {
  const from = env.from;
  if (S.contacts.get(from)?.blocked) return;

  if (env.type === ENVELOPE.offer) {
    let res;
    try {
      res = core.handshakeOffer(env.body);
    } catch (e) {
      if (e.code !== 'duplicate') console.warn('offer rejected', e.message);
      return;
    }
    await persistPeer(res.peerId);
    if (res.answer) await queueRaw(res.peerId, ENVELOPE.answer, res.answer);
    if (res.reoffer) await queueRaw(res.peerId, ENVELOPE.offer, res.reoffer);
    await ensureContact(res.peerId);
    emit('session', { peerId: res.peerId });
    flushAgain = true;
    return;
  }

  if (env.type === ENVELOPE.answer) {
    let res;
    try {
      res = core.handshakeAnswer(env.body);
    } catch (e) {
      if (e.code !== 'no_pending') console.warn('answer rejected', e.message);
      return;
    }
    await persistPeer(res.peerId);
    await queueRaw(res.peerId, ENVELOPE.message, res.confirm);
    lastRepair.delete(res.peerId);
    emit('session', { peerId: res.peerId });
    flushAgain = true;
    return;
  }

  if (env.type !== ENVELOPE.message) return;

  let d;
  try {
    d = core.decrypt(env.body);
  } catch (e) {
    if (e.code === 'duplicate') return;
    const peer = e.detail?.peerId || from;
    if ((e.code === 'no_session' || e.code === 'undecryptable') && peer === from) await repair(peer);
    else console.warn('message rejected', e.message);
    return;
  }
  if (d.peerId !== from) {
    // Authenticated by the ratchet, but delivered by another account.
    // Nothing to fear cryptographically; still, drop it rather than guess.
    await persistPeer(d.peerId);
    return;
  }
  await persistPeer(from);
  if (d.promoted || d.kind === 'confirm') {
    emit('session', { peerId: from });
    flushAgain = true;
  }
  if (d.kind === 'app') await handlePayload(from, d.text, env.ts);
  await checkRekey(from);
}

function validId(x) { return typeof x === 'string' && /^[0-9a-f]{8,64}$/.test(x); }

async function handlePayload(peerId, text, serverTs) {
  let p;
  try { p = JSON.parse(text); } catch { return; }
  if (!p || typeof p !== 'object') return;
  const conv = S.convs.get(peerId);
  if (conv?.note === 'undecryptable') { conv.note = 'renewed'; }

  if (p.t === 'rcpt') {
    if (!Array.isArray(p.ids)) return;
    const status = p.s === 'r' ? 'read' : 'delivered';
    for (const id of p.ids.slice(0, 200)) if (validId(id)) await setStatus(peerId, id, status);
    return;
  }
  if (!validId(p.id)) return;
  if (await findMessageKey(peerId, p.id)) return; // already have it

  await ensureContact(peerId);
  const msg = { id: p.id, dir: 'in', ts: serverTs, status: 'received' };
  if (p.t === 'text' && typeof p.body === 'string') {
    msg.kind = 'text';
    msg.text = p.body.slice(0, MAX_TEXT);
  } else if (p.t === 'file' && typeof p.blob === 'string' && typeof p.key === 'string') {
    msg.kind = 'file';
    msg.file = {
      name: String(p.name || 'file').slice(0, 200),
      mime: String(p.mime || 'application/octet-stream').slice(0, 100),
      size: Number(p.size) || 0,
      blob: p.blob.slice(0, 64),
      key: p.key.slice(0, 64),
    };
  } else {
    return; // a newer client's message type: ignore rather than misrender
  }
  const visible = S.active === peerId && document.visibilityState === 'visible';
  await storeMessage(peerId, msg);
  queueReceipt(peerId, 'd', msg.id);
  if (visible) {
    if (S.settings.receipts) queueReceipt(peerId, 'r', msg.id);
  } else {
    const c = S.convs.get(peerId);
    c.pendingRead = [...(c.pendingRead || []), msg.id].slice(-500);
    await saveConvs();
    emit('notify', { peerId });
  }
}

// ── sync loop ────────────────────────────────────────────────────────────────

let running = false;
let abort = null;
const device = randomId(12);

export function startSync() {
  if (running) return;
  running = true;
  loop();
  flush();
}

export function stopSync() {
  running = false;
  abort?.abort();
}

function setConnected(v) {
  if (S.connected === v) return;
  S.connected = v;
  emit('connection', v);
  if (v) flush();
}

async function loop() {
  let backoff = 1000;
  while (running) {
    try {
      await syncOnce();
      backoff = 1000;
    } catch (e) {
      if (!running) return;
      if (e.code === 'replaced') {
        running = false;
        emit('replaced');
        return;
      }
      if (e.code === 'network' || e.status >= 500 || e.status === 429) setConnected(false);
      else console.warn('sync', e);
      await sleep(backoff);
      backoff = Math.min(backoff * 2, 30000);
    }
  }
}

async function syncOnce() {
  abort = new AbortController();
  const res = await api.sync(device, ack, 25, abort.signal);
  if (!res || !Array.isArray(res.envelopes)) {
    throw Object.assign(new Error('unexpected sync response'), { detail: res });
  }
  setConnected(true);

  let last = ack;
  for (const env of res.envelopes) {
    try {
      await lock(() => handle(env));
    } catch (e) {
      console.error('envelope', e);
    }
    last = Math.max(last, env.seq);
  }
  if (last !== ack) {
    ack = last;
    await vault.put('sync', { ack });
    if (flushAgain && !flushing) flush();
  }
  for (const sig of res.signals || []) {
    if (sig.kind === 'typing') S.typing.set(sig.from, Date.now() + 6000);
    else S.typing.delete(sig.from);
    emit('typing', { peerId: sig.from });
  }
}

// ── attachments ──────────────────────────────────────────────────────────────

const blobCache = new Map(); // blob id → object URL

function cacheBlob(id, blob) {
  if (!blobCache.has(id)) blobCache.set(id, URL.createObjectURL(blob));
  return blobCache.get(id);
}

/** Downloads and decrypts an attachment; returns an object URL. */
export async function openAttachment(file) {
  if (blobCache.has(file.blob)) return blobCache.get(file.blob);
  const data = await api.downloadBlob(file.blob);
  const plain = core.blobDecrypt(file.key, data).data;
  // Only a few types are ever rendered inline; everything else downloads.
  return cacheBlob(file.blob, new Blob([plain], { type: inlineType(file.mime) }));
}

export function inlineType(mime) {
  return /^image\/(png|jpeg|gif|webp|avif)$/.test(mime) ? mime : 'application/octet-stream';
}

export function revokeBlobs() {
  for (const url of blobCache.values()) URL.revokeObjectURL(url);
  blobCache.clear();
}

// ── presence ─────────────────────────────────────────────────────────────────

export async function refreshPresence(ids) {
  if (!ids.length) return;
  try {
    const { online } = await api.presence(ids.slice(0, 200));
    for (const [id, v] of Object.entries(online)) S.online.set(id, v);
    emit('presence');
  } catch { /* presence is best effort */ }
}
