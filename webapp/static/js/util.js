// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO
//
// DOM and small helpers. Every node in the app is built through h(), which
// only ever sets text through textContent and attributes through
// setAttribute. Nothing parses HTML, so text from other people can never
// become markup (the CSP's Trusted Types policy enforces it in Chromium).

const SVG_NS = 'http://www.w3.org/2000/svg';

/**
 * h('button', { class: 'x', onclick: fn, 'aria-label': 'Send' }, child, …)
 * Children may be strings, nodes, arrays, or null/false (skipped).
 */
export function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  if (attrs) setAttrs(el, attrs);
  append(el, children);
  return el;
}

function setAttrs(el, attrs) {
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith('on') && typeof v === 'function') {
      el.addEventListener(k.slice(2), v);
    } else if (k === 'class') {
      el.className = Array.isArray(v) ? v.filter(Boolean).join(' ') : v;
    } else if (k === 'dataset') {
      Object.assign(el.dataset, v);
    } else if (k === 'value' || k === 'checked' || k === 'disabled' || k === 'selected') {
      el[k] = v;
    } else if (k === 'href') {
      el.setAttribute('href', safeHref(v));
    } else {
      el.setAttribute(k, v === true ? '' : String(v));
    }
  }
}

function append(el, children) {
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
}

/** Replace all children of el. */
export function mount(el, ...children) {
  el.replaceChildren();
  append(el, children);
  return el;
}

/** An icon from the sprite in index.html. */
export function icon(name, cls = 'icon') {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('class', cls);
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('focusable', 'false');
  const use = document.createElementNS(SVG_NS, 'use');
  use.setAttribute('href', '#i-' + name);
  svg.append(use);
  return svg;
}

/** Only http(s), blob:, mailto: and same-document links survive. */
export function safeHref(v) {
  const s = String(v);
  if (s.startsWith('#') || s.startsWith('/')) return s;
  try {
    const u = new URL(s, location.href);
    if (['http:', 'https:', 'blob:', 'mailto:'].includes(u.protocol)) return u.href;
  } catch { /* fall through */ }
  return '#';
}

/**
 * Message text with web addresses turned into links. Only http and https
 * URLs become links, they open in a new context with no referrer and no
 * window.opener, and their visible text is the address itself, so a link
 * cannot pretend to go somewhere else.
 */
const URL_RE = /\bhttps?:\/\/[^\s<>"'‏‎]+[^\s<>"'.,;:!?)\]}‏‎]/giu;
export function linkify(text) {
  const out = [];
  let last = 0;
  for (const m of text.matchAll(URL_RE)) {
    if (m.index > last) out.push(text.slice(last, m.index));
    out.push(h('a', { href: m[0], target: '_blank', rel: 'noopener noreferrer nofollow', dir: 'ltr' }, m[0]));
    last = m.index + m[0].length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

export const b64 = {
  fromBytes(u8) {
    let s = '';
    for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode(...u8.subarray(i, i + 0x8000));
    return btoa(s);
  },
  toBytes(str) {
    const bin = atob(str);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  },
};

export function randomId(bytes = 16) {
  const u8 = crypto.getRandomValues(new Uint8Array(bytes));
  return Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function randomB64(bytes = 16) {
  return b64.fromBytes(crypto.getRandomValues(new Uint8Array(bytes)));
}

/** A stable pale hue per person: identity, not data. */
export function personHue(id) {
  let x = 0;
  for (let i = 0; i < id.length; i++) x = (x * 31 + id.charCodeAt(i)) >>> 0;
  // 12 hues 30° apart, skipping 250-300 (violet/indigo, house rule).
  const hues = [5, 35, 65, 95, 125, 155, 185, 215, 240, 320, 345, 20];
  return hues[x % hues.length];
}

export function initials(name) {
  const s = (name || '?').trim();
  const first = [...s][0] || '?';
  return first.toLocaleUpperCase();
}

export function avatar(name, id, size = 'md') {
  const el = h('span', { class: ['avatar', 'avatar-' + size], 'aria-hidden': 'true' }, initials(name));
  el.style.setProperty('--hue', personHue(id || name || ''));
  return el;
}

/** Run async jobs one at a time, in order. */
export function serial() {
  let tail = Promise.resolve();
  return (fn) => {
    const run = tail.then(fn, fn);
    tail = run.catch(() => {});
    return run;
  };
}

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export function debounce(fn, ms) {
  let t;
  return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
}

export function formatBytes(n, lang) {
  const units = ['B', 'KB', 'MB', 'GB'];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  const nf = new Intl.NumberFormat(lang === 'fa' ? 'fa-IR' : 'en', { maximumFractionDigits: i ? 1 : 0 });
  return `${nf.format(n)} ${units[i]}`;
}

export function download(name, blob) {
  const url = URL.createObjectURL(blob);
  const a = h('a', { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 30_000);
}
