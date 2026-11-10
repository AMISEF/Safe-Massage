// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO
//
// Everything before the chat screen: welcome, passphrase, profile,
// unlock and restore. Each step renders into the right-hand panel; the
// left side states what the product is and what the handshake does.

import { h, icon, mount, debounce } from '../util.js';
import { t, getLang, setLang, errorText } from '../i18n.js';
import { api } from '../api.js';
import * as session from '../session.js';

const MIN_PASS = 10;

function story() {
  const step = (k, v) => h('div', { class: 'gate-step' }, h('dt', null, k), h('dd', null, v));
  const fa = getLang() === 'fa';
  return h('section', { class: 'gate-story' },
    h('span', { class: 'brand' }, icon('mark', 'mark'), t('appName')),
    h('div', { class: 'gate-claim' },
      h('h2', null, fa ? 'گفت‌وگوی خصوصی، حتی در برابر کوانتوم' : 'Private, even against quantum computers'),
      h('p', null, t('tagline'))),
    h('dl', { class: 'gate-handshake' },
      step(fa ? 'راز مشترک' : 'Shared secret', h('span', null, h('b', null, 'ML-KEM-768'), ' + X25519')),
      step(fa ? 'امضا' : 'Signatures', h('span', null, h('b', null, 'ML-DSA-65'), ' + Ed25519')),
      step(fa ? 'پیام‌ها' : 'Messages', h('span', null, h('b', null, 'Double Ratchet'), ', XChaCha20-Poly1305')),
      step(fa ? 'سرور' : 'The server', fa ? 'فقط متن رمزشده را جابه‌جا می‌کند' : 'relays ciphertext it cannot open')));
}

function langSwitch(rerender) {
  const b = (code, label) => h('button', {
    type: 'button', 'aria-pressed': String(getLang() === code), lang: code,
    onclick: () => { setLang(code); rerender(); },
  }, label);
  return h('div', { class: 'seg', role: 'group', 'aria-label': t('language') }, b('fa', 'فارسی'), b('en', 'English'));
}

function layout(root, panel, rerender) {
  mount(root, h('main', { class: 'gate' },
    story(),
    h('section', { class: 'gate-panel' }, panel, h('div', { class: 'gate-foot gate-form' }, langSwitch(rerender)))));
  root.className = '';
  const first = root.querySelector('input, button.btn-primary');
  first?.focus();
}

function field({ id, label, type = 'text', hint, autocomplete, dir, prefix, value = '' }) {
  const input = h('input', {
    class: 'input', id, type, autocomplete, dir, value, spellcheck: 'false', autocapitalize: 'off',
    'aria-describedby': hint ? id + '-hint' : null,
  });
  const box = prefix ? h('div', { class: 'input-prefix' }, h('span', { 'aria-hidden': 'true' }, prefix), input) : input;
  const hintEl = hint ? h('p', { class: 'hint', id: id + '-hint' }, hint) : null;
  return { el: h('div', { class: 'field' }, h('label', { class: 'label', for: id }, label), box, hintEl), input, hint: hintEl };
}

function busy(btn, on, label) {
  btn.disabled = on;
  if (label) btn.textContent = label;
}

// ── first run ────────────────────────────────────────────────────────────────

export function showWelcome(root, done) {
  const render = () => layout(root, h('div', { class: 'gate-form' },
    h('h1', null, t('appName')),
    h('p', { class: 'lead' }, t('tagline')),
    h('div', { class: 'gate-actions' },
      h('button', { class: 'btn btn-primary btn-block', type: 'button', onclick: () => showPassphrase(root, done) }, t('createAccount')),
      h('button', { class: 'btn btn-block', type: 'button', onclick: () => showRestore(root, done) }, t('restore'))),
    h('p', { class: 'hint' }, t('haveBackup'))), render);
  render();
}

function showPassphrase(root, done) {
  const render = () => {
    const p1 = field({ id: 'pass1', label: t('passLabel'), type: 'password', hint: t('passHint'), autocomplete: 'new-password' });
    const p2 = field({ id: 'pass2', label: t('passAgain'), type: 'password', autocomplete: 'new-password' });
    const err = h('p', { class: 'error-line', role: 'alert' });
    const next = h('button', { class: 'btn btn-primary btn-block', type: 'submit' }, t('next'));
    const form = h('form', {
      class: 'gate-form', novalidate: true,
      onsubmit: (e) => {
        e.preventDefault();
        const a = p1.input.value;
        if ([...a].length < MIN_PASS) { err.textContent = t('passShort'); p1.input.setAttribute('aria-invalid', 'true'); p1.input.focus(); return; }
        if (a !== p2.input.value) { err.textContent = t('passMismatch'); p2.input.setAttribute('aria-invalid', 'true'); p2.input.focus(); return; }
        showProfile(root, done, { passphrase: a });
      },
    },
      h('div', { class: 'progress', 'aria-hidden': 'true' }, h('span', { class: 'w-50' })),
      h('h1', null, t('passTitle')),
      h('p', { class: 'lead' }, t('passLead')),
      p1.el, p2.el, err,
      h('div', { class: 'gate-actions' }, next,
        h('button', { class: 'btn btn-text', type: 'button', onclick: () => showWelcome(root, done) }, t('back'))));
    layout(root, form, render);
  };
  render();
}

/**
 * The profile step serves two cases: a brand-new identity (passphrase set,
 * keys not yet generated) and a restored identity that has no account on
 * this server yet (keys already loaded).
 */
function showProfile(root, done, { passphrase, restored = false }) {
  let cfg = { registration: 'open' };
  const render = () => {
    const name = field({ id: 'dn', label: t('displayName'), autocomplete: 'nickname', dir: 'auto' });
    const user = field({ id: 'un', label: t('username'), hint: t('usernameHint'), autocomplete: 'username', dir: 'ltr', prefix: '@' });
    const invite = field({ id: 'inv', label: t('invite'), hint: t('inviteHint'), autocomplete: 'off', dir: 'ltr' });
    invite.el.hidden = cfg.registration !== 'invite';
    const err = h('p', { class: 'error-line', role: 'alert' });
    const submit = h('button', { class: 'btn btn-primary btn-block', type: 'submit' }, t('createFinish'));

    const check = debounce(async () => {
      const v = user.input.value.trim().toLowerCase();
      if (v.length < 3) { user.hint.textContent = t('usernameHint'); user.hint.className = 'hint'; return; }
      try {
        const r = await api.usernameAvailable(v);
        if (user.input.value.trim().toLowerCase() !== v) return;
        user.hint.textContent = r.available ? t('usernameFree') : t('usernameTaken');
        user.hint.className = 'hint ' + (r.available ? 'is-good' : 'is-bad');
      } catch (e) {
        user.hint.textContent = e.code === 'bad_username' ? t('usernameBad') : t('usernameHint');
        user.hint.className = 'hint' + (e.code === 'bad_username' ? ' is-bad' : '');
      }
    }, 350);
    user.input.addEventListener('input', check);

    const form = h('form', {
      class: 'gate-form', novalidate: true,
      onsubmit: async (e) => {
        e.preventDefault();
        err.textContent = '';
        const displayName = name.input.value.trim();
        const username = user.input.value.trim().replace(/^@/, '').toLowerCase();
        if (!displayName) { name.input.focus(); return; }
        if (!/^[a-z][a-z0-9_]{2,31}$/.test(username)) { err.textContent = t('usernameHint'); user.input.focus(); return; }
        busy(submit, true, t('creating'));
        try {
          if (!restored) {
            // Keys are generated here, in the WebAssembly core; the vault is
            // written only once the server has accepted the account.
            await session.createLocal(passphrase);
          }
          await session.register({ username, displayName, invite: invite.input.value.trim() });
          done();
        } catch (e2) {
          if (!restored) await session.eraseDevice();
          err.textContent = e2.code === 'username_taken' ? t('usernameTaken') : errorText(e2);
          busy(submit, false, t('createFinish'));
        }
      },
    },
      h('div', { class: 'progress', 'aria-hidden': 'true' }, h('span', { class: 'w-100' })),
      h('h1', null, t('profileTitle')),
      h('p', { class: 'lead' }, restored ? t('notRegistered') : t('profileLead')),
      name.el, user.el, invite.el, err,
      h('div', { class: 'gate-actions' }, submit));
    layout(root, form, render);
  };
  render();
  api.config().then((c) => { cfg = c; const inv = root.querySelector('#inv')?.closest('.field'); if (inv) inv.hidden = c.registration !== 'invite'; }).catch(() => {});
}

/** Register an identity that is already loaded (restored, or interrupted sign-up). */
export function showRestoredProfile(root, done) {
  showProfile(root, done, { restored: true });
}

// ── returning ────────────────────────────────────────────────────────────────

export function showUnlock(root, header, done) {
  const render = () => {
    const pass = field({ id: 'pass', label: t('passLabel'), type: 'password', autocomplete: 'current-password' });
    const err = h('p', { class: 'error-line', role: 'alert' });
    const submit = h('button', { class: 'btn btn-primary btn-block', type: 'submit' }, t('unlock'));
    const form = h('form', {
      class: 'gate-form', novalidate: true,
      onsubmit: async (e) => {
        e.preventDefault();
        if (!pass.input.value) return;
        err.textContent = '';
        busy(submit, true, t('unlocking'));
        // Let the button repaint before Argon2id occupies the thread.
        await new Promise((r) => setTimeout(r, 30));
        try {
          await session.unlock(pass.input.value);
          pass.input.value = '';
          await done();
        } catch (e2) {
          session.lock();
          err.textContent = errorText(e2);
          busy(submit, false, t('unlock'));
          pass.input.select();
        }
      },
    },
      h('h1', null, t('unlockTitle')),
      h('p', { class: 'lead' }, t('unlockLead')),
      pass.el, err,
      h('div', { class: 'gate-actions' }, submit),
      h('p', { class: 'gate-id ltr', title: t('yourId') }, header.id),
      h('div', { class: 'gate-actions' },
        h('button', {
          class: 'btn btn-text', type: 'button',
          onclick: async () => {
            if (!confirm(t('resetConfirm'))) return;
            await session.eraseDevice();
            location.reload();
          },
        }, t('forgot'))));
    layout(root, form, render);
  };
  render();
}

function showRestore(root, done) {
  const render = () => {
    const fileInput = h('input', { class: 'input', id: 'bf', type: 'file', accept: '.json,application/json' });
    const pass = field({ id: 'rp', label: t('passLabel'), type: 'password', autocomplete: 'current-password' });
    const err = h('p', { class: 'error-line', role: 'alert' });
    const submit = h('button', { class: 'btn btn-primary btn-block', type: 'submit' }, t('restore'));
    const form = h('form', {
      class: 'gate-form', novalidate: true,
      onsubmit: async (e) => {
        e.preventDefault();
        err.textContent = '';
        const file = fileInput.files?.[0];
        if (!file || file.size > 1 << 20) { err.textContent = t('badBackup'); return; }
        const backup = session.parseBackup(await file.text());
        if (!backup) { err.textContent = t('badBackup'); return; }
        busy(submit, true, t('unlocking'));
        await new Promise((r) => setTimeout(r, 30));
        try {
          await session.restoreBackup(backup, pass.input.value);
        } catch (e2) {
          session.lock();
          await session.eraseDevice();
          err.textContent = errorText(e2);
          busy(submit, false, t('restore'));
          return;
        }
        try {
          await session.login();
          await done();
        } catch (e3) {
          if (e3.code === 'not_registered') showProfile(root, done, { restored: true });
          else { err.textContent = errorText(e3); busy(submit, false, t('restore')); }
        }
      },
    },
      h('h1', null, t('restoreTitle')),
      h('p', { class: 'lead' }, t('restoreLead')),
      h('div', { class: 'field' }, h('label', { class: 'label', for: 'bf' }, t('backupFile')), fileInput),
      pass.el, err,
      h('div', { class: 'gate-actions' }, submit,
        h('button', { class: 'btn btn-text', type: 'button', onclick: () => showWelcome(root, done) }, t('back'))));
    layout(root, form, render);
  };
  render();
}
