// Shared view fragments: severity/confidence/role chips, empty states, finding helpers.
import { h, icon } from '../dom.js';
import { t, num } from '../i18n.js';

export const sevBadge = (s) => h('span', { class: `sev-badge ${s}` }, t(`sev.${s}`));
export const confChip = (c) => h('span', { class: `chip conf-${c}`, 'data-tip': t('f.confidence'), title: t('f.confidence') }, t(`conf.${c}`));
export const roleChip = (r) => (r && r !== 'independent' ? h('span', { class: `chip role-${r}` }, t(`role.${r}`)) : null);

export function loc(f) {
  return `${f.file}${f.line ? `:${f.line}` : ''}${f.line && f.column ? `:${f.column}` : ''}`;
}

export function emptyState(iconName, title, hint, ...actions) {
  return h('div', { class: 'empty' }, h('div', { class: 'ic' }, icon(iconName)), h('b', {}, title), hint ? h('div', {}, hint) : null, actions.length ? h('div', { class: 'row' }, actions) : null);
}

export function noAnalysis(go) {
  return h('div', { class: 'page' }, emptyState('workspace', t('c.no_analysis'), t('c.no_analysis_hint'),
    h('button', { class: 'btn btn-primary', onClick: () => go('#/dashboard') }, t('c.go_dashboard'))));
}

export function errorBox(e, retry) {
  return h('div', { class: 'callout bad', role: 'alert' }, h('b', {}, t('c.error')), h('div', { class: 'small' }, String(e?.message || e)),
    retry ? h('button', { class: 'btn btn-sm', style: { marginTop: '8px' }, onClick: retry }, t('c.retry')) : null);
}

export function sevCounts(summary) {
  return ['critical', 'high', 'medium', 'low', 'info'].map((s) => h('div', { class: `stat sev ${s}` }, h('b', {}, num(summary[s])), h('span', {}, t(`sev.${s}`))));
}

/** Severity totals as a bordered strip of stat cells. */
export function statStrip(summary) { return h('div', { class: 'stats' }, sevCounts(summary)); }

export function findingAsText(f) {
  return [
    `[${f.severity.toUpperCase()}] ${f.title}`, `${t('f.id')}: ${f.id}  ${t('f.rule')}: ${f.rule_id}`, `${t('f.location')}: ${loc(f)}`,
    `${t('f.confidence')}: ${f.confidence}  ${t('f.role')}: ${f.role}`, '', f.explanation, f.direct_cause && `${t('f.direct')}: ${f.direct_cause}`,
    f.root_cause && `${t('f.root')}: ${f.root_cause}`, f.impact && `${t('f.impact')}: ${f.impact}`, f.recommended_fix && `${t('f.fix')}: ${f.recommended_fix}`,
    f.fix_steps?.length && `${t('f.steps')}:\n${f.fix_steps.map((s, i) => `  ${i + 1}. ${s}`).join('\n')}`,
    f.code_context && `\n${f.code_context}`,
  ].filter(Boolean).join('\n');
}

export function seg(options, value, onChange, label) {
  const el = h('div', { class: 'seg', role: 'group', 'aria-label': label || '' });
  for (const [v, text] of options) {
    el.append(h('button', { type: 'button', 'aria-pressed': String(v === value), onClick: () => {
      for (const b of el.children) b.setAttribute('aria-pressed', 'false');
      el.querySelector(`[data-v="${CSS.escape(v)}"]`).setAttribute('aria-pressed', 'true');
      onChange(v);
    }, 'data-v': v }, text));
  }
  return el;
}

export function toggle(checked, onChange, label) {
  const input = h('input', { type: 'checkbox', 'aria-label': label || '', onChange: (e) => onChange(e.target.checked) });
  input.checked = !!checked;
  return h('label', { class: 'toggle' }, input, h('span', {}));
}

export function download(name, content, mime) {
  const blob = content instanceof Blob ? content : new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = h('a', { href: url, download: name });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

export function base64ToBytes(b64) {
  const bin = atob(b64); const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
