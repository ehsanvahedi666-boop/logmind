// Transport to the LogMind engine. In the desktop app it uses Tauri IPC (one `api` command);
// in the development bridge (tests) it uses a token-protected localhost endpoint.

export class ApiError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}

const tauri = window.__TAURI__;
export const isDesktop = !!(tauri && tauri.core);

let token = null;
if (!isDesktop) {
  const m = /token=([0-9a-f]{64})/.exec(location.hash);
  if (m) { sessionStorage.setItem('lm_token', m[1]); history.replaceState(null, '', location.pathname + '#/'); }
  token = sessionStorage.getItem('lm_token');
}

export async function call(method, params = {}) {
  let res;
  try {
    if (isDesktop) {
      res = await tauri.core.invoke('api', { method, params });
    } else {
      const r = await fetch('/api', { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` }, body: JSON.stringify({ method, params }) });
      if (r.status === 401) throw new ApiError('unauthorized', 'Development bridge rejected the session token.');
      res = await r.json();
    }
  } catch (e) {
    if (e instanceof ApiError) throw e;
    throw new ApiError('transport', String(e && e.message ? e.message : e));
  }
  if (!res || !res.ok) throw new ApiError(res?.error?.code || 'error', res?.error?.message || 'Unknown error');
  return res.data;
}

/** Native file/folder pickers (desktop only). Returns array of paths or null. */
export async function pickPaths({ directory = false, multiple = true } = {}) {
  if (!isDesktop || !tauri.dialog) return null;
  const r = await tauri.dialog.open({ directory, multiple, title: directory ? 'Select folder' : 'Select files' });
  if (!r) return [];
  return Array.isArray(r) ? r : [r];
}

export async function pickSavePath(defaultName, ext) {
  if (!isDesktop || !tauri.dialog) return null;
  return await tauri.dialog.save({ defaultPath: defaultName, filters: [{ name: ext.toUpperCase(), extensions: [ext] }] });
}

/** Subscribe to native drag-and-drop (desktop). Callback receives {type, paths}. */
export async function onNativeDrop(cb) {
  if (!isDesktop || !tauri.event) return false;
  await tauri.event.listen('tauri://drag-enter', () => cb({ type: 'enter' }));
  await tauri.event.listen('tauri://drag-leave', () => cb({ type: 'leave' }));
  await tauri.event.listen('tauri://drag-drop', (e) => cb({ type: 'drop', paths: e.payload?.paths || [] }));
  return true;
}
