// AI assistant: offline deterministic explanations, or provider requests gated by an explicit
// preview of the exact payload and a one-time confirmation token.
import { h, icon, toast, dialog } from '../dom.js';
import { t } from '../i18n.js';
import { call } from '../api.js';
import { state, emit } from '../store.js';
import { noAnalysis } from './common.js';

/** Ask a question. Returns a message {role, text, label, kind} or null when the user declines. */
export async function ask(question, finding) {
  const a = state.analysis;
  const pv = await call('v1.ai_preview', { analysis_id: a.id, question, ...(finding ? { finding_id: finding.id } : {}) });
  if (pv.mode === 'offline') return { role: 'assistant', kind: 'offline', text: pv.text, label: t('ai.deterministic') };
  if (pv.remote && !pv.consent_remote) { toast(t('ai.consent_missing'), 'error', 7000); return null; }
  const ok = await dialog({
    title: t('ai.preview_title'), wide: true,
    body: h('div', { class: 'col' },
      h('div', {}, t('ai.preview_body'), ' ', h('b', { class: 'ltr' }, pv.destination), ' ', h('span', { class: `chip ${pv.remote ? 'role-primary' : 'conf-high'}` }, pv.remote ? t('ai.remote') : t('ai.local'))),
      h('div', { class: 'xs faint ltr' }, `${pv.provider} · ${pv.model} · ${pv.bytes} bytes`),
      h('div', { class: 'payload ltr', 'data-testid': 'ai-payload' }, pv.payload)),
    actions: [{ label: t('c.cancel'), value: false }, { label: t('ai.confirm_send'), value: true, class: 'btn-primary' }],
  });
  if (!ok) return null;
  const r = await call('v1.ai_ask', { token: pv.token });
  return { role: 'assistant', kind: 'ai', text: r.text, label: `${t('ai.hypothesis')} · ${r.provider} · ${r.model}` };
}

export function message(m) {
  return h('div', { class: `msg ${m.role === 'user' ? 'user' : ''}` },
    m.role !== 'user' ? h('div', { class: 'meta' }, m.kind === 'ai' ? h('span', { class: 'chip chip-ai' }, t('src.ai')) : h('span', { class: 'chip conf-high' }, t('src.rule')), ' ', m.label) : null,
    m.text);
}

/** Compact explain panel used inside the inspector. */
export function explainPanel(finding) {
  const out = h('div', { class: 'col' });
  const btn = h('button', { class: 'btn', 'data-testid': 'explain' }, icon('spark'), t('tab.ai'));
  btn.addEventListener('click', async () => {
    btn.disabled = true;
    try { const m = await ask(t('ai.explain_default'), finding); if (m) out.replaceChildren(message(m)); }
    catch (e) { toast(e.message, 'error', 7000); }
    finally { btn.disabled = false; }
  });
  const st = state.aiStatus;
  return h('div', { class: 'col' },
    st && st.provider === 'offline' ? h('div', { class: 'callout small' }, t('ai.offline')) : null,
    h('div', { class: 'row' }, btn), out);
}

export function assistantView(go) {
  const a = state.analysis;
  if (!a) return noAnalysis(go);
  const f = state.finding;
  let scope = f ? 'finding' : 'analysis';
  const log = h('div', { class: 'chat', 'aria-live': 'polite' }, state.chat.map(message));
  const input = h('textarea', { class: 'input', rows: '3', placeholder: t('ai.ask'), 'aria-label': t('ai.ask') });
  const send = h('button', { class: 'btn btn-primary', 'data-testid': 'ai-send' }, icon('spark'), t('ai.send'));
  const submit = async () => {
    const q = input.value.trim() || t('ai.explain_default');
    send.disabled = true;
    const um = { role: 'user', text: q }; state.chat.push(um); log.append(message(um));
    try {
      const m = await ask(q, scope === 'finding' ? f : null);
      if (m) { state.chat.push(m); log.append(message(m)); input.value = ''; }
    } catch (e) { toast(e.message, 'error', 8000); }
    finally { send.disabled = false; }
  };
  send.addEventListener('click', submit);
  input.addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) submit(); });
  const st = state.aiStatus || { provider: 'offline' };
  const scopeSeg = h('div', { class: 'seg' }, [['finding', t('ai.scope_finding')], ['analysis', t('ai.scope_analysis')]].map(([v, l]) => h('button', {
    'aria-pressed': String(v === scope), disabled: v === 'finding' && !f,
    onClick: (e) => { scope = v; for (const b of e.target.parentElement.children) b.setAttribute('aria-pressed', String(b === e.target)); },
  }, l)));
  return h('div', { class: 'page' }, h('div', { class: 'page-narrow' },
    h('div', { class: 'page-head' }, h('div', { class: 'grow' }, h('h1', {}, t('ai.title')), h('p', {}, t('ai.sub'))),
      h('span', { class: `chip ${st.remote ? 'role-primary' : 'conf-high'}` }, `${st.provider}${st.provider !== 'offline' ? ` · ${st.model}` : ''}`)),
    st.provider === 'offline' ? h('div', { class: 'callout', style: { marginBottom: '16px' } }, t('ai.offline')) : null,
    f ? h('div', { class: 'small muted', style: { marginBottom: '8px' } }, `${t('ai.scope_finding')}: `, h('b', {}, f.title)) : null,
    h('div', { class: 'row', style: { marginBottom: '16px' } }, scopeSeg, h('button', { class: 'btn btn-ghost btn-sm', onClick: () => { state.chat = []; log.replaceChildren(); emit('chat'); } }, icon('trash'), t('c.delete'))),
    log,
    h('div', { class: 'col', style: { marginTop: '16px' } }, input, h('div', { class: 'row' }, h('span', { class: 'xs faint grow' }, 'Ctrl+Enter'), send))));
}
