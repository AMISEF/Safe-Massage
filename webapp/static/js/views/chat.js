// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO
//
// The chat screen: the frame (top bar and chat list), the sheet (the open
// conversation or the share card) and the details column.

import { h, icon, mount, avatar, linkify, formatBytes, download, debounce } from '../util.js';
import { t, getLang, fmtNumber, fmtTime, fmtListTime, fmtDay, fmtDateTime, errorText } from '../i18n.js';
import { core } from '../core.js';
import { api } from '../api.js';
import * as E from '../engine.js';
import { S } from '../engine.js';
import { renderSettings } from './settings.js';

const PAGE = 80;
let root, els = {}, cfg = { maxBlobBytes: 26 << 20 };
let query = '';
let showDetails = false;
let conv = null; // { peerId, rows: [[key, msg]], earliest, done }

export const toast = (text) => {
  const el = h('div', { class: 'toast' }, text);
  document.getElementById('toasts').append(el);
  setTimeout(() => el.remove(), 3800);
};

// ── routing ──────────────────────────────────────────────────────────────────

export function route() {
  const hash = location.hash;
  const m = /^#\/c\/([1-9A-HJ-NP-Za-km-z]{64,96})$/.exec(hash);
  if (m) open(m[1]);
  else if (hash === '#/settings') openSettings();
  else close();
}

const go = (hash) => { if (location.hash !== hash) location.hash = hash; else route(); };

function open(peerId) {
  if (!core.validPeerId(peerId).valid || peerId === S.me.id) return go('');
  S.active = peerId;
  els.shell.classList.add('is-open');
  if (!S.contacts.has(peerId)) E.ensureContact(peerId);
  else E.refreshProfile(peerId);
  conv = { peerId, rows: [], earliest: undefined, done: false };
  renderSheet();
  loadPage();
  E.markRead(peerId);
  E.refreshPresence([peerId]);
  renderList();
}

function openSettings() {
  S.active = null;
  conv = null;
  els.shell.classList.add('is-open');
  mount(els.sheet, renderSettings({ toast, back: () => go('') }));
  els.sheet.classList.remove('has-details');
  renderList();
}

function close() {
  S.active = null;
  conv = null;
  els.shell.classList.remove('is-open');
  renderSheet();
  renderList();
}

// ── shell ────────────────────────────────────────────────────────────────────

export async function mountChat(container) {
  root = container;
  root.className = '';
  api.config().then((c) => { cfg = c; }).catch(() => {});

  const search = h('input', {
    class: 'input', type: 'search', placeholder: t('searchChats'), 'aria-label': t('searchChats'), dir: 'auto',
    oninput: debounce((e) => { query = e.target.value.trim().toLowerCase(); renderList(); }, 120),
  });
  els.list = h('nav', { class: 'chat-list', 'aria-label': t('chats') });
  els.net = h('span', { class: 'net', hidden: S.connected }, icon('alert', 'icon-sm'), t('netOffline'));
  els.me = h('button', { class: 'me-btn', type: 'button', onclick: () => go('#/settings'), 'aria-label': t('settings') });
  els.sheet = h('main', { class: 'sheet' });
  els.shell = h('div', { class: 'shell' },
    h('header', { class: 'topbar' },
      h('a', { class: 'brand', href: '#' }, icon('mark', 'mark'), t('appName')),
      h('span', { class: 'grow' }),
      els.net,
      els.me),
    h('aside', { class: 'sidebar' },
      h('div', { class: 'list-tools' },
        h('div', { class: 'list-head' },
          h('h2', null, t('chats')),
          h('button', { class: 'icon-btn', type: 'button', 'aria-label': t('newChat'), title: t('newChat'), onclick: openFind }, icon('plus'))),
        h('div', { class: 'search' }, icon('search'), search)),
      els.list),
    els.sheet);
  mount(root, els.shell);
  renderMe();

  E.on('convs', renderList);
  E.on('contacts', () => { renderList(); renderMe(); if (conv) renderHead(); if (showDetails && conv) renderDetails(); });
  E.on('message', onMessage);
  E.on('history-cleared', ({ peerId }) => { if (conv?.peerId === peerId) { conv.rows = []; conv.done = true; renderMessages(); } });
  E.on('session', ({ peerId }) => { if (conv?.peerId === peerId) { renderProt(); if (showDetails) renderDetails(); } });
  E.on('typing', ({ peerId }) => { if (conv?.peerId === peerId) renderHead(); renderList(); });
  E.on('presence', () => { if (conv) renderHead(); });
  E.on('connection', (v) => { els.net.hidden = v; });
  E.on('notify', ({ peerId }) => notify(peerId));

  // Typing indicators expire on their own.
  setInterval(() => {
    const now = Date.now();
    let changed = false;
    for (const [id, until] of S.typing) if (until < now) { S.typing.delete(id); changed = true; }
    if (changed) { renderList(); if (conv) renderHead(); }
  }, 1500);
  // Presence of the open conversation.
  setInterval(() => { if (conv && document.visibilityState === 'visible') E.refreshPresence([conv.peerId]); }, 30_000);
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && conv) E.markRead(conv.peerId);
  });

  window.addEventListener('hashchange', route);
  route();
}

function renderMe() {
  const me = S.me;
  if (!me) return;
  mount(els.me, avatar(me.displayName, me.id, 'sm'), h('span', { class: 'name' }, me.displayName), icon('gear', 'icon-sm'));
}

// ── chat list ────────────────────────────────────────────────────────────────

function lastLine(c) {
  if (S.typing.has(c.peerId)) return [h('span', { class: 'is-typing' }, t('typing'))];
  const parts = [];
  if (c.note === 'undecryptable') parts.push(icon('alert', 'icon-sm'));
  if (c.lastDir === 'out') parts.push(h('span', null, t('you') + ':'));
  if (c.lastKind === 'file') parts.push(icon('file', 'icon-sm'));
  parts.push(h('span', { dir: 'auto' }, c.lastText || ''));
  return parts;
}

function renderList() {
  if (!els.list) return;
  const rows = [];
  const matches = (id) => {
    if (!query) return true;
    const c = S.contacts.get(id);
    return [c?.displayName, c?.username, id].some((x) => x && x.toLowerCase().includes(query.replace(/^@/, '')));
  };
  const convs = [...S.convs.values()].filter((c) => c.lastTs && matches(c.peerId)).sort((a, b) => b.lastTs - a.lastTs);

  for (const c of convs) {
    const name = E.displayName(c.peerId);
    const unread = c.unread || 0;
    rows.push(h('button', {
      class: ['chat-row', unread && 'is-unread'], type: 'button',
      'aria-current': String(S.active === c.peerId),
      onclick: () => go('#/c/' + c.peerId),
    },
      avatar(name, c.peerId),
      h('span', { class: 'who' }, h('bdi', null, name)),
      h('span', { class: 'when num' }, fmtListTime(c.lastTs)),
      h('span', { class: 'last' }, lastLine(c)),
      unread ? h('span', { class: 'badge num', 'aria-label': `${unread} unread` }, fmtNumber(unread))
        : c.note === 'undecryptable' ? h('span', { class: 'note-mark' }, icon('alert', 'icon-sm')) : h('span')));
  }

  // When searching, contacts without a conversation are listed too.
  if (query) {
    const extra = [...S.contacts.values()].filter((c) => c.isContact && !S.convs.get(c.id)?.lastTs && matches(c.id));
    if (extra.length) {
      rows.push(h('p', { class: 'list-section' }, t('findPeople')));
      for (const c of extra) {
        rows.push(h('button', { class: 'chat-row', type: 'button', onclick: () => go('#/c/' + c.id) },
          avatar(E.displayName(c.id), c.id),
          h('span', { class: 'who' }, h('bdi', null, E.displayName(c.id))), h('span'),
          h('span', { class: 'last ltr' }, c.username ? '@' + c.username : ''), h('span')));
      }
    }
    if (query.replace(/^@/, '').length >= 3) {
      rows.push(h('div', { class: 'list-empty' },
        h('button', { class: 'btn', type: 'button', onclick: () => openFind(query) }, icon('search', 'icon-sm'), t('findPeople'))));
    }
  }

  if (!rows.length) {
    rows.push(h('div', { class: 'list-empty' },
      h('p', null, query ? t('noResults') : t('noChats')),
      !query && h('p', null, t('noChatsAction')),
      h('button', { class: 'btn', type: 'button', onclick: () => openFind() }, icon('search', 'icon-sm'), t('findPeople'))));
  }
  mount(els.list, rows);
}

// ── sheet ────────────────────────────────────────────────────────────────────

function renderSheet() {
  els.sheet.classList.toggle('has-details', !!(conv && showDetails));
  if (!conv) {
    mount(els.sheet, welcome());
    return;
  }
  els.head = h('header', { class: 'conv-head' });
  els.prot = h('div', { class: 'prot', role: 'status' });
  els.request = h('div', { class: 'request-bar', hidden: true });
  els.msgs = h('div', { class: 'messages-inner' });
  els.scroller = h('div', { class: 'messages', tabindex: '0', 'aria-label': t('message') }, els.msgs);
  els.composer = composer();
  els.details = h('aside', { class: 'details', 'aria-label': t('details'), hidden: !showDetails });
  mount(els.sheet,
    h('section', { class: 'conv' },
      els.head,
      h('div', { class: 'conv-body' }, h('div', null, els.prot, els.request), els.scroller),
      els.composer),
    els.details);
  renderHead();
  renderProt();
  renderRequest();
  renderMessages();
  if (showDetails) renderDetails();
}

function copyRow(k, v, mono) {
  return h('div', { class: 'kv-row' },
    h('span', { class: 'k' }, k),
    h('span', { class: ['v', mono && 'mono', 'ltr'] }, v),
    h('button', {
      class: 'icon-btn', type: 'button', 'aria-label': t('copy') + ': ' + k, title: t('copy'),
      onclick: async () => { await navigator.clipboard.writeText(v); toast(t('copied')); },
    }, icon('copy')));
}

function welcome() {
  const me = S.me;
  return h('section', { class: 'welcome' },
    h('div', { class: 'welcome-card' },
      h('h1', null, t('pickChat')),
      h('p', { class: 'lead' }, t('pickChatLead')),
      h('div', { class: 'kv' },
        copyRow(t('yourUsername'), '@' + me.username),
        copyRow(t('yourId'), me.id, true)),
      h('div', null, h('button', { class: 'btn btn-primary', type: 'button', onclick: () => openFind() }, icon('search', 'icon-sm'), t('findPeople')))));
}

function renderHead() {
  if (!conv || !els.head) return;
  const id = conv.peerId;
  const c = S.contacts.get(id);
  const name = E.displayName(id);
  const sub = [];
  if (S.typing.has(id)) sub.push(h('span', { class: 'is-typing' }, t('typing')));
  else if (S.online.get(id)) sub.push(h('span', { class: 'is-online' }, t('online')));
  if (c?.username) sub.push(h('span', { class: 'ltr' }, '@' + c.username));
  mount(els.head,
    h('button', { class: 'icon-btn back', type: 'button', 'aria-label': t('back'), onclick: () => go('') }, icon('back')),
    avatar(name, id),
    h('div', { class: 'who' }, h('h1', null, h('bdi', null, name)), h('p', { class: 'sub' }, sub)),
    h('button', {
      class: 'icon-btn', type: 'button', 'aria-label': t('details'), title: t('details'),
      'aria-pressed': String(showDetails), onclick: toggleDetails,
    }, icon('info')));
}

function toggleDetails() {
  showDetails = !showDetails;
  els.details.hidden = !showDetails;
  els.sheet.classList.toggle('has-details', showDetails);
  renderHead();
  if (showDetails) renderDetails();
}

/** The protection line: what protects this conversation right now. */
function renderProt() {
  if (!conv || !els.prot) return;
  const id = conv.peerId;
  const st = core.peerStatus(id);
  const c = S.contacts.get(id);
  const note = S.convs.get(id)?.note;
  els.prot.classList.toggle('is-pending', !st.established);
  const verified = c?.verified;
  mount(els.prot,
    icon(st.established ? 'lock' : 'clock', 'icon-sm'),
    h('span', { class: 'state' }, st.established ? t('protReady') : (note === 'undecryptable' ? t('protRepair') : t('protPending'))),
    st.established && st.epoch > 1 ? h('span', { class: 'num' }, t('sessionNote', { n: fmtNumber(st.epoch) })) : null,
    h('span', { class: 'grow' }),
    h('button', { class: 'btn btn-text', type: 'button', onclick: () => { if (!showDetails) toggleDetails(); } },
      verified ? icon('shield', 'icon-sm') : null, verified ? t('protVerified') : t('protUnverified')));
}

function renderRequest() {
  if (!conv) return;
  const c = S.contacts.get(conv.peerId);
  const show = c && !c.isContact && !c.blocked;
  els.request.hidden = !show;
  if (!show) return;
  mount(els.request,
    h('p', null, h('span', { dir: 'auto' }, E.displayName(conv.peerId)), ' ', t('notContact')),
    h('button', { class: 'btn', type: 'button', onclick: () => E.updateContact(conv.peerId, { isContact: true }).then(renderRequest) }, t('addContact')),
    h('button', { class: 'btn btn-danger', type: 'button', onclick: () => setBlocked(true) }, t('block')));
}

async function setBlocked(blocked) {
  await E.updateContact(conv.peerId, { blocked });
  renderSheet();
}

// ── messages ─────────────────────────────────────────────────────────────────

async function loadPage() {
  const c = conv;
  const rows = await E.loadMessages(c.peerId, PAGE, c.earliest);
  if (c !== conv) return;
  if (rows.length < PAGE) c.done = true;
  if (rows.length) c.earliest = rows[0][0];
  const prevHeight = els.scroller.scrollHeight;
  const first = !c.rows.length;
  c.rows = [...rows, ...c.rows];
  renderMessages();
  if (first) els.scroller.scrollTop = els.scroller.scrollHeight;
  else els.scroller.scrollTop = els.scroller.scrollHeight - prevHeight;
}

function statusIcon(msg) {
  switch (msg.status) {
    case 'queued': return h('span', { title: t('msgQueued') }, icon('clock', 'icon-sm'));
    case 'sending': return h('span', { title: t('msgSending') }, icon('clock', 'icon-sm'));
    case 'sent': return h('span', { title: t('msgSent') }, icon('check', 'icon-sm'));
    case 'delivered': return h('span', { title: t('msgDelivered') }, icon('checks', 'icon-sm'));
    case 'read': return h('span', { class: 'is-read', title: t('msgRead') }, icon('checks', 'icon-sm'));
    case 'failed': return h('span', { class: 'is-failed', title: t('msgFailed') }, icon('alert', 'icon-sm'));
    default: return null;
  }
}

function fileBody(msg) {
  const f = msg.file || {};
  const isImage = /^image\/(png|jpeg|gif|webp|avif)$/.test(f.mime || '');
  const box = h('div');
  const row = h('div', { class: 'file' },
    h('span', { class: 'file-ic' }, icon('file')),
    h('span', null, h('span', { class: 'name', dir: 'auto', title: f.name }, f.name), h('br'), h('span', { class: 'size num' }, formatBytes(f.size || 0, getLang()))),
    f.blob ? h('button', {
      class: 'icon-btn', type: 'button', 'aria-label': t('download') + ': ' + f.name, title: t('download'),
      onclick: async () => {
        try {
          const url = await E.openAttachment(f);
          const blob = await (await fetch(url)).blob();
          download(f.name, blob);
        } catch (e) {
          toast(e.status === 404 ? t('attachmentExpired') : errorText(e));
        }
      },
    }, icon('down')) : null);
  if (isImage && f.blob) {
    const img = h('img', { class: 'shot', alt: f.name, loading: 'lazy' });
    img.addEventListener('load', () => {
      const sc = els.scroller;
      if (sc && sc.scrollHeight - sc.scrollTop - sc.clientHeight < img.height + 120) sc.scrollTop = sc.scrollHeight;
    });
    E.openAttachment(f).then((url) => { img.src = url; }).catch(() => img.remove());
    box.append(img);
  }
  box.append(row);
  return box;
}

function messageEl(key, msg, prev) {
  const gap = !prev || prev.dir !== msg.dir || msg.ts - prev.ts > 5 * 60_000;
  const body = msg.kind === 'file' ? fileBody(msg) : h('span', { dir: 'auto' }, linkify(msg.text || ''));
  const el = h('div', {
    class: ['msg', msg.dir, gap && 'gap', msg.status === 'failed' && 'is-failed'],
    dataset: { key },
  },
    h('div', { class: 'bubble' }, body,
      h('div', { class: 'meta' }, h('time', { class: 'num', datetime: new Date(msg.ts).toISOString(), title: fmtDateTime(msg.ts) }, fmtTime(msg.ts)),
        msg.dir === 'out' ? statusIcon(msg) : null)));
  if (msg.status === 'failed') {
    el.querySelector('.bubble').addEventListener('click', () => E.retry(conv.peerId, key));
    el.querySelector('.bubble').setAttribute('title', t('msgFailed'));
  }
  return el;
}

function renderMessages() {
  if (!conv || !els.msgs) return;
  const out = [];
  if (!conv.done) out.push(h('button', { class: 'btn btn-text load-earlier', type: 'button', onclick: loadPage }, t('loadEarlier')));
  let prev = null;
  let day = '';
  for (const [key, msg] of conv.rows) {
    const d = new Date(msg.ts).toDateString();
    if (d !== day) {
      day = d;
      out.push(h('div', { class: 'day' }, fmtDay(msg.ts)));
      prev = null;
    }
    out.push(messageEl(key, msg, prev));
    prev = msg;
  }
  const note = S.convs.get(conv.peerId)?.note;
  if (note === 'undecryptable') out.push(h('p', { class: 'sys' }, t('msgUndecryptable')));
  if (note === 'renewed') out.push(h('p', { class: 'sys is-ok' }, t('sessionRenewed')));
  mount(els.msgs, out);
}

function onMessage({ peerId, key, msg, update }) {
  if (!conv || conv.peerId !== peerId) return;
  const atBottom = els.scroller.scrollHeight - els.scroller.scrollTop - els.scroller.clientHeight < 80;
  const i = conv.rows.findIndex(([k]) => k === key);
  if (i >= 0) conv.rows[i] = [key, msg];
  else if (!update) {
    conv.rows.push([key, msg]);
    conv.rows.sort((a, b) => (a[0] < b[0] ? -1 : 1));
  }
  renderMessages();
  renderProt();
  if (atBottom || msg.dir === 'out') els.scroller.scrollTop = els.scroller.scrollHeight;
  if (msg.dir === 'in' && document.visibilityState === 'visible') E.markRead(peerId);
}

// ── composer ─────────────────────────────────────────────────────────────────

function composer() {
  const c = conv && S.contacts.get(conv.peerId);
  if (c?.blocked) {
    return h('div', { class: 'blocked-bar' }, h('span', null, t('blocked')),
      h('button', { class: 'btn', type: 'button', onclick: () => setBlocked(false) }, t('unblock')));
  }
  const ta = h('textarea', {
    rows: '1', dir: 'auto', placeholder: t('typeMessage'), 'aria-label': t('typeMessage'), maxlength: '8000',
  });
  const send = h('button', { class: 'send', type: 'submit', 'aria-label': t('send'), title: t('send'), disabled: true }, icon('send'));
  const file = h('input', { type: 'file', hidden: true, 'aria-hidden': 'true', tabindex: '-1' });
  const grow = () => { ta.style.height = 'auto'; ta.style.height = Math.min(ta.scrollHeight + 2, 180) + 'px'; };

  const submit = () => {
    const text = ta.value;
    if (!text.trim()) return;
    ta.value = '';
    grow();
    send.disabled = true;
    E.sendText(conv.peerId, text).catch((e) => toast(errorText(e)));
  };
  ta.addEventListener('input', () => { send.disabled = !ta.value.trim(); grow(); if (ta.value) E.typing(conv.peerId); });
  ta.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); submit(); }
  });
  file.addEventListener('change', async () => {
    const f = file.files?.[0];
    file.value = '';
    if (!f) return;
    try {
      await E.sendFile(conv.peerId, f, cfg.maxBlobBytes);
    } catch (e) {
      toast(e.code === 'too_large' ? t('tooLarge', { size: formatBytes(cfg.maxBlobBytes, getLang()) }) : errorText(e));
    }
  });
  return h('form', { class: 'composer', onsubmit: (e) => { e.preventDefault(); submit(); } },
    h('button', { class: 'icon-btn', type: 'button', 'aria-label': t('attach'), title: t('attach'), onclick: () => file.click() }, icon('clip')),
    h('div', { class: 'composer-inner' }, ta),
    send, file);
}

// ── details ──────────────────────────────────────────────────────────────────

function renderDetails() {
  if (!conv || !els.details) return;
  const id = conv.peerId;
  const c = S.contacts.get(id) || { id };
  const name = E.displayName(id);
  const st = core.peerStatus(id);
  let number = '';
  try { number = core.safetyNumber(id).number; } catch { /* malformed id */ }
  const groups = number.split(' ');
  const fact = (k, v) => h('div', { class: 'fact' }, h('span', { class: 'k' }, k), h('span', null, v));

  mount(els.details,
    h('div', { class: 'details-head' },
      h('h2', null, t('details')),
      h('button', { class: 'icon-btn', type: 'button', 'aria-label': t('close'), onclick: toggleDetails }, icon('close'))),
    h('section', { class: 'profile' },
      avatar(name, id, 'lg'),
      h('p', { class: 'nm' }, h('bdi', null, name)),
      c.username ? h('p', { class: 'un ltr' }, '@' + c.username) : null,
      c.verified ? h('span', { class: 'pill pill-positive' }, icon('shield', 'icon-sm'), t('verifiedOn')) : h('span', { class: 'pill' }, t('protUnverified'))),
    h('section', null,
      h('h3', null, t('safetyTitle')),
      h('p', { class: 'hint' }, t('safetyLead', { name })),
      h('div', { class: 'safety', 'aria-label': t('safetyTitle') }, groups.map((g) => h('span', null, g))),
      h('div', null, h('button', {
        class: c.verified ? 'btn' : 'btn btn-primary', type: 'button',
        onclick: () => E.updateContact(id, { verified: !c.verified, verifiedAt: Date.now() }).then(() => { renderDetails(); renderProt(); }),
      }, c.verified ? t('unmarkVerified') : t('markVerified')))),
    h('section', null,
      h('h3', null, t('sessionTitle')),
      h('div', { class: 'facts' },
        fact(t('sessionKex'), t('sessionKexValue')),
        fact(t('sessionSig'), t('sessionSigValue')),
        fact(t('sessionCipher'), t('sessionCipherValue')),
        fact(t('sessionSince'), st.established ? h('span', { class: 'num' }, fmtDateTime(st.since * 1000)) : t('sessionNone')),
        fact(t('sessionCount'), h('span', { class: 'num' }, fmtNumber(st.epoch || 0)))),
      h('div', null, h('button', {
        class: 'btn', type: 'button',
        onclick: async () => { await E.renewSession(id); renderProt(); toast(t('protPending')); },
      }, t('rekeyNow')))),
    h('section', null,
      h('h3', null, t('peerId')),
      h('p', { class: 'hint ltr' }, id)),
    h('section', { class: 'actions' },
      h('button', {
        class: 'btn btn-text', type: 'button',
        onclick: async () => { if (confirm(t('clearConfirm'))) await E.clearHistory(id); },
      }, t('clearHistory')),
      h('button', { class: 'btn btn-text', type: 'button', onclick: () => setBlocked(!c.blocked) }, c.blocked ? t('unblock') : t('block')),
      c.isContact ? h('button', {
        class: 'btn btn-text', type: 'button',
        onclick: () => E.updateContact(id, { isContact: false }).then(() => { renderDetails(); renderRequest(); }),
      }, t('removeContact')) : null));
}

// ── find people ──────────────────────────────────────────────────────────────

function openFind(initial = '') {
  const input = h('input', {
    class: 'input', type: 'search', dir: 'ltr', autocomplete: 'off', spellcheck: 'false',
    placeholder: '@username', 'aria-label': t('findPeople'), value: initial.replace(/^@/, ''),
  });
  const results = h('div', { class: 'results', role: 'list' });
  const status = h('p', { class: 'hint', role: 'status' }, t('findLead'));
  const dialog = h('dialog', { class: 'dialog', 'aria-labelledby': 'find-title' },
    h('div', { class: 'dialog-head' },
      h('h2', { id: 'find-title' }, t('findPeople')),
      h('button', { class: 'icon-btn', type: 'button', 'aria-label': t('close'), onclick: () => dialog.close() }, icon('close'))),
    h('div', { class: 'dialog-body' }, input, status, results));

  const pick = (u) => {
    dialog.close();
    if (!S.contacts.has(u.id)) {
      S.contacts.set(u.id, { id: u.id, username: u.username, displayName: u.displayName, isContact: true, verified: false, blocked: false, addedAt: Date.now() });
      E.saveContacts();
    } else {
      E.updateContact(u.id, { isContact: true });
    }
    go('#/c/' + u.id);
  };
  const resultRow = (u) => h('button', { class: 'result', type: 'button', role: 'listitem', onclick: () => pick(u) },
    avatar(u.displayName, u.id), h('span', null, h('span', { class: 'nm' }, h('bdi', null, u.displayName)), h('br'), h('span', { class: 'un ltr' }, '@' + u.username)),
    h('span'));

  let seq = 0;
  const run = debounce(async () => {
    const q = input.value.trim().replace(/^@/, '');
    const mine = ++seq;
    if (core.validPeerId(q).valid) {
      try {
        const u = await api.userById(q);
        if (mine === seq) { mount(results, resultRow(u)); status.textContent = ''; }
      } catch { if (mine === seq) { mount(results); status.textContent = t('noResults'); } }
      return;
    }
    if (q.length < 3) { mount(results); status.textContent = q ? t('searchMin') : t('findLead'); return; }
    try {
      const { users } = await api.search(q);
      if (mine !== seq) return;
      mount(results, users.map(resultRow));
      status.textContent = users.length ? '' : t('noResults');
    } catch (e) {
      if (mine === seq) status.textContent = errorText(e);
    }
  }, 250);
  input.addEventListener('input', run);
  dialog.addEventListener('close', () => dialog.remove());
  document.body.append(dialog);
  dialog.showModal();
  input.focus();
  if (initial) run();
}

// ── notifications ────────────────────────────────────────────────────────────

function notify(peerId) {
  if (!S.settings.notify || document.visibilityState === 'visible') return;
  if (!('Notification' in window) || Notification.permission !== 'granted') return;
  const n = new Notification(E.displayName(peerId), { body: t('newMessage'), tag: peerId, icon: '/icon.svg', silent: false });
  n.onclick = () => { window.focus(); go('#/c/' + peerId); n.close(); };
}
