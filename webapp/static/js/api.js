// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO
//
// The server API (internal/server). Everything sent here is either public
// (profile, public keys, signatures) or already encrypted by the core.

export class ApiError extends Error {
  constructor(status, code, message) {
    super(message || code);
    this.status = status;
    this.code = code;
  }
}

let token = null;
let onUnauthorized = null;

export function setToken(t) { token = t; }
export function onAuthLost(fn) { onUnauthorized = fn; }

async function request(method, path, { json, body, headers = {}, signal, auth = true, retryAuth = true } = {}) {
  const init = { method, headers: { ...headers }, signal, credentials: 'omit', cache: 'no-store' };
  if (json !== undefined) {
    init.headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(json);
  } else if (body !== undefined) {
    init.body = body;
  }
  if (auth && token) init.headers.Authorization = 'Bearer ' + token;

  let res;
  try {
    res = await fetch('/api/v1' + path, init);
  } catch (e) {
    if (e.name === 'AbortError') throw e;
    throw new ApiError(0, 'network', 'The server could not be reached.');
  }
  if (res.status === 401 && auth && retryAuth && onUnauthorized) {
    // Tokens expire; the account's keys can always sign a fresh login.
    if (await onUnauthorized()) return request(method, path, { json, body, headers, signal, auth, retryAuth: false });
  }
  if (res.status === 204) return null;
  const isJSON = (res.headers.get('Content-Type') || '').startsWith('application/json');
  if (!res.ok) {
    const err = isJSON ? (await res.json()).error || {} : {};
    throw new ApiError(res.status, err.code || 'http_' + res.status, err.message);
  }
  return isJSON ? res.json() : res;
}

export const api = {
  config: () => request('GET', '/config', { auth: false }),
  usernameAvailable: (name) => request('GET', '/usernames/' + encodeURIComponent(name), { auth: false }),
  challenge: (peerId) => request('POST', '/auth/challenge', { json: { peerId }, auth: false }),
  login: (proof) => request('POST', '/auth/login', { json: proof, auth: false }),
  register: (req) => request('POST', '/auth/register', { json: req, auth: false }),
  revoke: () => request('POST', '/auth/revoke'),

  me: () => request('GET', '/me'),
  updateMe: (patch) => request('PATCH', '/me', { json: patch }),
  deleteMe: () => request('DELETE', '/me'),

  search: (q) => request('GET', '/users/search?q=' + encodeURIComponent(q)),
  userById: (id) => request('GET', '/users/by-id/' + encodeURIComponent(id)),
  userByUsername: (name) => request('GET', '/users/by-username/' + encodeURIComponent(name)),
  presence: (peers) => request('POST', '/presence', { json: { peers } }),

  send: (to, type, id, body) => request('POST', '/envelopes', { json: { to, type, id, body } }),
  sync: (device, ack, wait, signal) =>
    request('GET', `/sync?device=${encodeURIComponent(device)}&ack=${ack}&wait=${wait}`, { signal }),
  signal: (to, kind) => request('POST', '/signals', { json: { to, kind } }),

  async uploadBlob(bytes) {
    return request('POST', '/blobs', { body: bytes, headers: { 'Content-Type': 'application/octet-stream' } });
  },
  async downloadBlob(id) {
    const res = await request('GET', '/blobs/' + encodeURIComponent(id));
    return new Uint8Array(await res.arrayBuffer());
  },
};

export const ENVELOPE = { offer: 1, answer: 2, message: 3 };
