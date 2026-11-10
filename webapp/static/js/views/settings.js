// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO
//
// Settings, in the sheet. Each control saves itself and shows a quiet
// "Saved" stamp (one save model for the whole view).

import { h, icon, download } from '../util.js';
import { t, getLang, setLang, errorText } from '../i18n.js';
import { core } from '../core.js';
import { api, setToken } from '../api.js';
import { vault } from '../db.js';
import * as E from '../engine.js';
import { S } from '../engine.js';
import * as session from '../session.js';
import { applyTheme } from '../theme.js';

const MIN_PASS = 10;

function row(title, desc, panel, cls) {
  return h('section', { class: ['set-row', cls] },
    h('header', null, h('h2', null, title), desc ? h('p', null, desc) : null),
    panel);
}

function toggle({ label, hint, checked, onchange }) {
  const id = 'sw-' + Math.random().toString(36).slice(2, 8);
  const input = h('input', { class: 'switch', type: 'checkbox', role: 'switch', id, checked, 'aria-describedby': id + '-h' });
  input.addEventListener('change', () => onchange(input.checked, input));
  return h('div', { class: 'switch-row' },
    h('label', { class: 'label', for: id }, label), input,
    h('p', { class: 'hint', id: id + '-h' }, hint));
}

function stamp(el) {
  el.textContent = t('saved');
  setTimeout(() => { el.textContent = ''; }, 1800);
}

export function renderSettings({ toast, back }) {
  const me = S.me;
  const view = h('div', { class: 'settings' });
  const inner = h('div', { class: 'settings-inner' });
  view.append(inner);

  // ── profile ──
  const nameIn = h('input', { class: 'input', id: 'set-name', value: me.displayName, dir: 'auto', maxlength: '64' });
  const userIn = h('input', { class: 'input', id: 'set-user', value: me.username, dir: 'ltr', maxlength: '32', spellcheck: 'false', autocapitalize: 'off' });
  const profErr = h('p', { class: 'error-line', role: 'alert' });
  const profStamp = h('span', { class: 'stamp', role: 'status' });
  const saveProfile = h('button', {
    class: 'btn', type: 'submit',
  }, t('save'));
  const profile = h('form', {
    class: 'set-panel pad',
    onsubmit: async (e) => {
      e.preventDefault();
      profErr.textContent = '';
      const patch = {};
      if (nameIn.value.trim() !== me.displayName) patch.displayName = nameIn.value.trim();
      const u = userIn.value.trim().replace(/^@/, '').toLowerCase();
      if (u !== me.username) patch.username = u;
      if (!Object.keys(patch).length) return;
      saveProfile.disabled = true;
      try {
        S.me = await api.updateMe(patch);
        Object.assign(me, S.me);
        E.emit('contacts');
        stamp(profStamp);
      } catch (e2) {
        profErr.textContent = errorText(e2);
      } finally {
        saveProfile.disabled = false;
      }
    },
  },
    h('div', { class: 'field' }, h('label', { class: 'label', for: 'set-name' }, t('displayName')), nameIn),
    h('div', { class: 'field' }, h('label', { class: 'label', for: 'set-user' }, t('username')),
      h('div', { class: 'input-prefix' }, h('span', { 'aria-hidden': 'true' }, '@'), userIn),
      h('p', { class: 'hint' }, t('usernameHint'))),
    profErr,
    h('div', { class: 'row-actions' }, profStamp, saveProfile));

  // ── privacy ──
  const privStamp = h('span', { class: 'stamp', role: 'status' });
  const setLocal = async (key, value) => { S.settings[key] = value; await E.saveSettings(); stamp(privStamp); };
  const privacy = h('div', { class: 'set-panel' },
    toggle({ label: t('readReceipts'), hint: t('readReceiptsHint'), checked: S.settings.receipts, onchange: (v) => setLocal('receipts', v) }),
    toggle({ label: t('typingIndicator'), hint: t('typingHint'), checked: S.settings.typing, onchange: (v) => setLocal('typing', v) }),
    toggle({
      label: t('sharePresence'), hint: t('sharePresenceHint'), checked: me.sharePresence,
      onchange: async (v, input) => {
        try { S.me = await api.updateMe({ sharePresence: v }); Object.assign(me, S.me); stamp(privStamp); }
        catch (e) { input.checked = !v; toast(errorText(e)); }
      },
    }),
    toggle({
      label: t('notifications'), hint: t('notificationsHint'), checked: S.settings.notify && typeof Notification !== 'undefined' && Notification.permission === 'granted',
      onchange: async (v, input) => {
        if (v && typeof Notification !== 'undefined' && Notification.permission !== 'granted') {
          const p = await Notification.requestPermission();
          if (p !== 'granted') { input.checked = false; toast(t('notificationsDenied')); return; }
        }
        setLocal('notify', v);
      },
    }),
    h('div', { class: 'row-actions' }, privStamp));

  // ── appearance ──
  const seg = (items, current, onpick, label) => {
    const group = h('div', { class: 'seg', role: 'group', 'aria-label': label });
    for (const [value, text, lang] of items) {
      group.append(h('button', {
        type: 'button', lang, 'aria-pressed': String(value === current),
        onclick: () => {
          for (const b of group.children) b.setAttribute('aria-pressed', 'false');
          group.querySelector(`[data-v="${value}"]`)?.setAttribute('aria-pressed', 'true');
          onpick(value);
        },
        dataset: { v: value },
      }, text));
    }
    return group;
  };
  const appearance = h('div', { class: 'set-panel' },
    h('div', { class: 'set-line' },
      h('span', { class: 'label' }, t('language')),
      seg([['fa', 'فارسی', 'fa'], ['en', 'English', 'en']], getLang(), (v) => { setLang(v); location.reload(); }, t('language'))),
    h('div', { class: 'set-line' },
      h('span', { class: 'label' }, t('theme')),
      seg([['system', t('themeSystem')], ['light', t('themeLight')], ['dark', t('themeDark')]], S.settings.theme,
        async (v) => { S.settings.theme = v; applyTheme(v); await E.saveSettings(); }, t('theme'))));

  // ── security ──
  const lockSel = h('select', { class: 'input', id: 'set-lock', 'aria-describedby': 'set-lock-h' },
    [5, 15, 30, 60, 240, 0].map((n) => h('option', { value: String(n), selected: S.settings.autoLock === n }, n ? t('minutes', { n }) : t('never'))));
  lockSel.style.width = 'auto';
  lockSel.addEventListener('change', async () => { S.settings.autoLock = Number(lockSel.value); await E.saveSettings(); toast(t('saved')); });

  const newPass = h('input', { class: 'input', id: 'set-pass', type: 'password', autocomplete: 'new-password' });
  const passErr = h('p', { class: 'error-line', role: 'alert' });
  const passBtn = h('button', { class: 'btn', type: 'submit' }, t('changePass'));
  const passForm = h('form', {
    onsubmit: async (e) => {
      e.preventDefault();
      passErr.textContent = '';
      if ([...newPass.value].length < MIN_PASS) { passErr.textContent = t('passShort'); return; }
      passBtn.disabled = true;
      await new Promise((r) => setTimeout(r, 30));
      try {
        await session.changePassphrase(newPass.value);
        newPass.value = '';
        toast(t('passChanged'));
      } catch (e2) { passErr.textContent = errorText(e2); }
      finally { passBtn.disabled = false; }
    },
  },
    h('div', { class: 'field' }, h('label', { class: 'label', for: 'set-pass' }, t('newPass')), newPass,
      h('p', { class: 'hint' }, t('changePassHint'))),
    passErr,
    h('div', { class: 'row-actions' }, passBtn));

  const security = h('div', { class: 'set-panel' },
    h('div', { class: 'set-line' },
      h('label', { class: 'label', for: 'set-lock' }, t('autoLock')), lockSel,
      h('p', { class: 'hint', id: 'set-lock-h' }, t('autoLockHint'))),
    h('div', { class: 'set-line' },
      h('span', { class: 'label' }, t('backup')),
      h('button', {
        class: 'btn', type: 'button',
        onclick: async () => {
          const b = await session.exportBackup();
          const date = new Date().toISOString().slice(0, 10);
          download(`safemassage-backup-${me.username}-${date}.json`, new Blob([JSON.stringify(b, null, 1)], { type: 'application/json' }));
        },
      }, icon('down', 'icon-sm'), t('backupDownload')),
      h('p', { class: 'hint' }, t('backupHint'))),
    h('div', { class: 'set-line' },
      h('span', { class: 'label' }, t('signOutOthers')),
      h('button', {
        class: 'btn', type: 'button',
        onclick: async () => {
          try {
            const res = await api.revoke();
            setToken(res.token);
            await vault.put('token', { token: res.token, expiresAt: res.expiresAt });
            toast(t('signedOutOthers'));
          } catch (e) { toast(errorText(e)); }
        },
      }, t('signOutOthers')),
      h('p', { class: 'hint' }, t('signOutOthersHint'))),
    h('div', { class: 'set-line' },
      h('span', { class: 'label' }, t('lockNow')),
      h('button', { class: 'btn', type: 'button', onclick: () => { session.lock(); location.reload(); } }, icon('lock', 'icon-sm'), t('lockNow'))),
    passForm);

  // ── about ──
  const v = core.version();
  const about = h('div', { class: 'set-panel pad' },
    h('p', { class: 'about-text' }, t('aboutText')),
    h('div', { class: 'facts' },
      h('div', { class: 'fact' }, h('span', { class: 'k' }, t('version')), h('span', { class: 'ltr num' }, v.version)),
      h('div', { class: 'fact' }, h('span', { class: 'k' }, t('protocol')), h('span', { class: 'ltr num' }, 'v' + v.protocol)),
      h('div', { class: 'fact' }, h('span', { class: 'k' }, t('server')), h('span', { class: 'ltr' }, location.host)),
      h('div', { class: 'fact' }, h('span', { class: 'k' }, t('yourId')), h('span', { class: 'ltr hint' }, me.id))));

  // ── danger ──
  const confirmIn = h('input', { class: 'input', id: 'del-confirm', dir: 'ltr', autocomplete: 'off', placeholder: me.username });
  const delBtn = h('button', { class: 'btn btn-danger', type: 'submit', disabled: true }, t('deleteAccount'));
  confirmIn.addEventListener('input', () => { delBtn.disabled = confirmIn.value.trim().replace(/^@/, '') !== me.username; });
  const danger = h('form', {
    class: 'set-panel pad',
    onsubmit: async (e) => {
      e.preventDefault();
      if (delBtn.disabled) return;
      delBtn.disabled = true;
      try {
        await api.deleteMe();
        E.stopSync();
        await session.eraseDevice();
        location.replace('/');
      } catch (e2) { toast(errorText(e2)); delBtn.disabled = false; }
    },
  },
    h('div', { class: 'field' }, h('label', { class: 'label', for: 'del-confirm' }, t('deleteConfirm')), confirmIn),
    h('div', { class: 'row-actions' }, delBtn));

  inner.append(
    h('div', { class: 'settings-title' },
      h('button', { class: 'icon-btn back', type: 'button', 'aria-label': t('back'), onclick: back }, icon('back')),
      h('h1', null, t('settings'))),
    row(t('profile'), t('profileLead'), profile),
    row(t('privacy'), null, privacy),
    row(t('appearance'), null, appearance),
    row(t('security'), null, security),
    row(t('about'), null, about),
    row(t('deleteAccount'), t('deleteAccountHint'), danger, 'danger'));
  return view;
}
