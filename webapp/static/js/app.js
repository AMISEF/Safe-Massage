// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO
//
// Boot: load the WebAssembly core, then show welcome, unlock or the chats.

import { loadCore } from './core.js';
import { h, mount } from './util.js';
import { t, detectLang, setLang } from './i18n.js';
import { applyTheme } from './theme.js';
import * as session from './session.js';
import * as E from './engine.js';
import { S } from './engine.js';
import { showWelcome, showUnlock, showRestoredProfile } from './views/gate.js';
import { mountChat } from './views/chat.js';

const root = document.getElementById('app');

setLang(detectLang());
applyTheme();

function fatal(text) {
  root.className = 'boot';
  mount(root, h('p', { class: 'boot-note' }, text));
}

/**
 * Only one tab may hold the sessions: two tabs advancing the same ratchet
 * would corrupt it. The Web Locks API arbitrates; a second tab offers to
 * take over, and the first one then stops and says so.
 */
let tabLock = null;
function holdTabLock() {
  if (!navigator.locks) return Promise.resolve();
  tabLock ??= new Promise((resolve) => {
    const acquire = (steal) => navigator.locks.request('safemassage-session', steal ? { steal: true } : { ifAvailable: true }, (lock) => {
      if (!lock) { showReplaced(() => acquire(true)); return undefined; }
      resolve();
      return new Promise(() => {}); // held for the life of the tab
    }).catch(() => {
      // Another tab stole the lock from us.
      E.stopSync();
      session.lock();
      showReplaced(() => location.reload());
    });
    acquire(false);
  });
  return tabLock;
}

function showReplaced(useHere) {
  const card = h('div', { class: 'overlay', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'rep-t' },
    h('div', { class: 'card' },
      h('h1', { id: 'rep-t' }, t('replacedTitle')),
      h('p', null, t('replacedLead')),
      h('button', { class: 'btn btn-primary', type: 'button', onclick: () => { card.remove(); useHere(); } }, t('useHere'))));
  document.body.append(card);
}

let idleTimer = null;
function armAutoLock() {
  const reset = () => {
    clearTimeout(idleTimer);
    const minutes = S.settings.autoLock;
    if (!minutes) return;
    idleTimer = setTimeout(() => { E.stopSync(); session.lock(); location.reload(); }, minutes * 60_000);
  };
  for (const ev of ['pointerdown', 'keydown', 'wheel', 'touchstart']) window.addEventListener(ev, reset, { passive: true });
  reset();
}

async function enter() {
  await holdTabLock();
  mount(root, h('p', { class: 'boot-note' }, t('loading')));
  root.className = 'boot';
  try {
    await session.resume();
  } catch (e) {
    if (e.code === 'not_registered') {
      // The identity exists on this device but the server does not know it
      // (the server was reset, or sign-up was interrupted). Register again.
      return showRestoredProfile(root, enter);
    }
    if (e.code !== 'network') throw e;
    // Offline: carry on with what is stored; sync reconnects by itself.
  }
  await E.loadAll();
  applyTheme(S.settings.theme);
  if (!S.me) {
    const h0 = await session.header();
    S.me = { id: h0.id, username: '', displayName: '', sharePresence: true };
  }
  await mountChat(root);
  // The server told this tab another device took over the account.
  E.on('replaced', () => showReplaced(() => location.reload()));
  E.startSync();
  armAutoLock();
}

async function main() {
  try {
    await loadCore();
  } catch {
    return fatal(t('noWasm'));
  }
  const header = await session.header();
  if (!header) return showWelcome(root, enter);
  showUnlock(root, header, enter);
}

main().catch((e) => {
  console.error(e);
  fatal(t('error'));
});
