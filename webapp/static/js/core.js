// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO
//
// Loads the WebAssembly core (cmd/messenger-wasm) and exposes it as `core`.
// Every cryptographic operation of the app happens inside it; this file
// only turns its { error, code } results into exceptions.

export class CoreError extends Error {
  constructor(name, out) {
    super(`${name}: ${out.error}`);
    this.code = out.code;
    this.detail = out;
  }
}

let api = null;

export async function loadCore() {
  if (api) return core;
  if (typeof WebAssembly !== 'object' || typeof globalThis.Go !== 'function') {
    throw new Error('This browser cannot run the WebAssembly core.');
  }
  const go = new globalThis.Go();
  const ready = new Promise((resolve) => { globalThis.__safeMassageCoreReady = resolve; });
  const response = fetch('/wasm/messenger.wasm', { credentials: 'same-origin' });
  let instance;
  try {
    ({ instance } = await WebAssembly.instantiateStreaming(response, go.importObject));
  } catch {
    // A server or proxy with the wrong MIME type defeats streaming.
    const bytes = await (await fetch('/wasm/messenger.wasm')).arrayBuffer();
    ({ instance } = await WebAssembly.instantiate(bytes, go.importObject));
  }
  go.run(instance);
  await ready;
  api = globalThis.SafeMassageCore;
  // Keep the API off the global object: nothing else on the page needs it.
  delete globalThis.SafeMassageCore;
  delete globalThis.__safeMassageCoreReady;
  return core;
}

export const core = new Proxy({}, {
  get(_, name) {
    // 'then': the proxy is returned from an async function, so it must not
    // look like a promise.
    if (typeof name !== 'string' || name === 'then') return undefined;
    return (...args) => {
      if (!api) throw new Error('core not loaded');
      const fn = api[name];
      if (typeof fn !== 'function') throw new Error(`core has no ${name}`);
      const out = fn(...args);
      if (out && out.error) throw new CoreError(name, out);
      return out;
    };
  },
});
