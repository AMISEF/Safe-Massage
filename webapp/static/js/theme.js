// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

const media = window.matchMedia('(prefers-color-scheme: dark)');
let current = localStorage.getItem('sm.theme') || 'system';

function resolve() {
  return current === 'system' ? (media.matches ? 'dark' : 'light') : current;
}

/** 'system' | 'light' | 'dark'. Kept in localStorage too, so the unlock
 *  screen (before the vault is open) already has the right theme. */
export function applyTheme(choice = current) {
  current = choice;
  localStorage.setItem('sm.theme', choice);
  document.documentElement.dataset.theme = resolve();
}

media.addEventListener('change', () => applyTheme(current));
