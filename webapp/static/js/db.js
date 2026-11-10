// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO
//
// IndexedDB, two layers:
//
//   raw   a key/value store of strings and plain objects
//   vault the same store with every value sealed by the core under the
//         vault key, the record's key bound in as associated data
//
// Only the vault header (key derivation parameters, the wrapped data key and
// the sealed identity) is stored unsealed: it is what unlocking needs.

import { core } from './core.js';

const DB_NAME = 'safemassage';
const STORE = 'kv';

let dbp = null;

function open() {
  if (!dbp) {
    dbp = new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, 1);
      req.onupgradeneeded = () => req.result.createObjectStore(STORE);
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
      req.onblocked = () => reject(new Error('database blocked by another tab'));
    });
  }
  return dbp;
}

function tx(mode, fn) {
  return open().then((db) => new Promise((resolve, reject) => {
    const t = db.transaction(STORE, mode);
    const store = t.objectStore(STORE);
    let result;
    Promise.resolve(fn(store)).then((r) => { result = r; });
    t.oncomplete = () => resolve(result);
    t.onerror = () => reject(t.error);
    t.onabort = () => reject(t.error || new Error('transaction aborted'));
  }));
}

const req = (r) => new Promise((resolve, reject) => {
  r.onsuccess = () => resolve(r.result);
  r.onerror = () => reject(r.error);
});

const range = (prefix) => IDBKeyRange.bound(prefix, prefix + '￿');

export const raw = {
  get: (key) => tx('readonly', (s) => req(s.get(key))),
  put: (key, value) => tx('readwrite', (s) => { s.put(value, key); }),
  del: (key) => tx('readwrite', (s) => { s.delete(key); }),
  keys: (prefix) => tx('readonly', (s) => req(s.getAllKeys(range(prefix)))),
  entries: (prefix, limit) => tx('readonly', async (s) => {
    const r = range(prefix);
    const [keys, values] = await Promise.all([req(s.getAllKeys(r, limit)), req(s.getAll(r, limit))]);
    return keys.map((k, i) => [k, values[i]]);
  }),
  /** The last `limit` entries under prefix with keys below `before`, oldest first. */
  tail: (prefix, limit, before) => tx('readonly', (s) => new Promise((resolve, reject) => {
    const upper = before ?? prefix + '￿';
    const r = IDBKeyRange.bound(prefix, upper, false, before !== undefined);
    const out = [];
    const cur = s.openCursor(r, 'prev');
    cur.onerror = () => reject(cur.error);
    cur.onsuccess = () => {
      const c = cur.result;
      if (!c || out.length >= limit) return resolve(out.reverse());
      out.push([c.key, c.value]);
      c.continue();
    };
  })),
  delPrefix: (prefix) => tx('readwrite', (s) => { s.delete(range(prefix)); }),
  async wipe() {
    const db = await open();
    db.close();
    dbp = null;
    await req(indexedDB.deleteDatabase(DB_NAME));
  },
};

/** Sealed records. Keys stay readable; values do not. */
export const vault = {
  async get(key) {
    const sealed = await raw.get(key);
    if (sealed === undefined) return undefined;
    return JSON.parse(core.open(key, sealed).text);
  },
  put(key, value) {
    return raw.put(key, core.seal(key, JSON.stringify(value)).sealed);
  },
  del: raw.del,
  async entries(prefix, limit) {
    return openAll(await raw.entries(prefix, limit));
  },
  async tail(prefix, limit, before) {
    return openAll(await raw.tail(prefix, limit, before));
  },
};

function openAll(rows) {
  const out = [];
  for (const [k, v] of rows) {
    try { out.push([k, JSON.parse(core.open(k, v).text)]); } catch { /* a damaged record is skipped */ }
  }
  return out;
}
