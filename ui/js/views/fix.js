// Fix review: diff viewer (split / unified), pre-apply verification, approve/reject, undo.
import { h, icon, toast, dialog, copyText } from '../dom.js';
import { t, fmtDate } from '../i18n.js';
import { call } from '../api.js';
import { state, refreshAnalysis, getSource } from '../store.js';
import { download } from './common.js';

export function diffView(lines, mode) {
  const rows = [];
  if (mode === 'unified') {
    for (const l of lines) {
      if (l.tag === '@') { rows.push(h('tr', { class: 'hunk' }, h('td', { colspan: '4' }))); continue; }
      const cls = l.tag === '+' ? 'add' : l.tag === '-' ? 'del' : '';
      rows.push(h('tr', { class: cls }, h('td', { class: 'n' }, l.old_no ?? ''), h('td', { class: 'n' }, l.new_no ?? ''), h('td', { class: 'n' }, l.tag === ' ' ? '' : l.tag), h('td', { class: 'c' }, l.text)));
    }
  } else {
    // Pair consecutive deletions with following additions to build side-by-side rows.
    let i = 0;
    while (i < lines.length) {
      const l = lines[i];
      if (l.tag === '@') { rows.push(h('tr', { class: 'hunk' }, h('td', { colspan: '4' }))); i++; continue; }
      if (l.tag === ' ') { rows.push(h('tr', {}, h('td', { class: 'n' }, l.old_no), h('td', { class: 'c' }, l.text), h('td', { class: 'n' }, l.new_no), h('td', { class: 'c' }, l.text))); i++; continue; }
      const dels = []; const adds = [];
      while (i < lines.length && lines[i].tag === '-') dels.push(lines[i++]);
      while (i < lines.length && lines[i].tag === '+') adds.push(lines[i++]);
      for (let k = 0; k < Math.max(dels.length, adds.length); k++) {
        const d = dels[k]; const a = adds[k];
        rows.push(h('tr', {}, h('td', { class: 'n' }, d?.old_no ?? ''), h('td', { class: `c ${d ? 'split-del' : ''}` }, d?.text ?? ''), h('td', { class: 'n' }, a?.new_no ?? ''), h('td', { class: `c ${a ? 'split-add' : ''}` }, a?.text ?? '')));
      }
    }
  }
  if (!lines.length) return h('div', { class: 'diff', 'data-testid': 'diff' }, h('div', { class: 'nochange' }, t('fix.no_text_change')));
  const head = mode === 'unified' ? null : h('thead', {}, h('tr', {}, h('td', { colspan: '2', class: 'muted', style: { padding: '6px 8px' } }, t('diff.original')), h('td', { colspan: '2', class: 'muted', style: { padding: '6px 8px' } }, t('diff.proposed'))));
  return h('div', { class: 'diff', 'data-testid': 'diff' }, h('table', {}, head, h('tbody', {}, rows)));
}

function verificationBlock(v) {
  const ok = v.status === 'PASS';
  return h('div', { class: `callout ${ok ? 'ok' : 'bad'}`, 'data-testid': 'verification' },
    h('div', { class: 'section-title' }, t('fix.verification')),
    h('div', {}, h('b', {}, ok ? t('fix.verify_pass') : t('fix.verify_fail'))),
    !ok && v.new_findings.length ? h('ul', { class: 'small' }, v.new_findings.map((x) => h('li', {}, x))) : null,
    !ok && !v.target_resolved ? h('div', { class: 'small' }, 'Target finding is still reported after applying the edit.') : null,
    h('div', { class: 'xs faint', style: { marginTop: '6px' } }, v.method));
}

/** Open the fix review dialog for a finding. Resolves when closed. */
export async function reviewFix(finding) {
  const a = state.analysis;
  let pv;
  try { pv = await call('v1.fix_preview', { analysis_id: a.id, finding_id: finding.id }); }
  catch (e) { toast(e.message, 'error', 7000); return; }
  let mode = 'split';
  const holder = h('div', {}, diffView(pv.lines, mode));
  const modeSeg = h('div', { class: 'seg' }, [['split', t('diff.split')], ['unified', t('diff.unified')]].map(([v, l]) => h('button', { 'aria-pressed': String(v === mode), onClick: (e) => {
    mode = v; holder.replaceChildren(diffView(pv.lines, mode));
    for (const b of e.target.parentElement.children) b.setAttribute('aria-pressed', String(b === e.target));
  } }, l)));
  const patched = async () => (await call('v1.fix_patched_text', { analysis_id: a.id, finding_id: finding.id })).text;
  const body = h('div', { class: 'col', style: { gap: '14px' } },
    h('div', { class: 'row' }, h('div', { class: 'grow' }, h('div', { class: 'section-title' }, t('fix.description')), h('div', {}, pv.description), h('div', { class: 'xs faint ltr' }, pv.file)), modeSeg),
    holder,
    pv.output_encoding && pv.input_encoding && pv.output_encoding !== pv.input_encoding ? h('div', { class: 'callout', 'data-testid': 'encoding-change' }, h('div', { class: 'section-title' }, t('fix.encoding')), h('div', { class: 'small' }, t('fix.encoding_body', { to: pv.output_encoding, from: pv.input_encoding }))) : null,
    pv.side_effects ? h('div', { class: 'callout warnc' }, h('div', { class: 'section-title' }, t('fix.side')), h('div', { class: 'small' }, pv.side_effects)) : null,
    verificationBlock(pv.verification),
    pv.can_apply_to_disk ? null : h('div', { class: 'callout' }, t('fix.pasted')));
  const result = await dialog({
    title: t('fix.preview_title'), wide: true, body,
    actions: [
      { label: t('c.reject'), value: 'reject', class: 'btn-ghost' },
      { label: t('fix.copy_patched'), value: null, run: async () => { if (await copyText(await patched())) toast(t('c.copied'), 'ok'); return false; } },
      { label: t('fix.save_patched'), value: null, run: async () => { download(pv.file.split('/').pop(), await patched(), 'text/plain'); return false; } },
      ...(pv.can_apply_to_disk ? [{ label: t('fix.apply_disk'), value: 'apply', class: 'btn-primary' }] : []),
    ],
  });
  if (result === 'apply') {
    const ok = await dialog({ title: t('fix.confirm_title'), body: h('p', { class: 'prose' }, t('fix.confirm_body')),
      actions: [{ label: t('c.cancel'), value: false }, { label: t('c.apply'), value: true, class: 'btn-primary' }] });
    if (!ok) return;
    try {
      const r = await call('v1.fix_apply', { analysis_id: a.id, finding_id: finding.id, expected_sha256: pv.original_sha256 });
      toast(r.status === 'FixVerified' ? t('fix.applied') : t('fix.applied_fail'), r.status === 'FixVerified' ? 'ok' : 'error', 6000);
      await getSource(finding.file, { force: true }).catch(() => {});
      await refreshAnalysis();
    } catch (e) { toast(e.message, 'error', 8000); }
  } else if (result === 'reject' || result === null) {
    await call('v1.fix_reject', { analysis_id: a.id, finding_id: finding.id }).catch(() => {});
    if (result === 'reject') toast(t('fix.rejected'));
  }
}

export async function undoFix(fix) {
  try {
    await call('v1.fix_undo', { fix_id: fix.id });
    toast(t('fix.undone'), 'ok');
    await getSource(fix.file, { force: true }).catch(() => {});
    await refreshAnalysis();
  } catch (e) { toast(e.message, 'error', 8000); }
}

export function fixHistory(fixes) {
  if (!fixes.length) return null;
  return h('div', {}, h('div', { class: 'section-title' }, t('fix.history')),
    h('div', { class: 'col' }, fixes.map((fx) => h('div', { class: 'ev' },
      h('span', { class: `chip ${fx.status === 'applied' ? 'conf-high' : 'conf-low'}` }, fx.status),
      h('div', { class: 't grow' }, h('div', { class: 'ltr' }, fx.file), h('div', { class: 'xs faint' }, fmtDate(fx.created_at))),
      fx.status === 'applied' ? h('button', { class: 'btn btn-sm', onClick: () => undoFix(fx), 'data-testid': 'undo' }, icon('undo'), t('c.undo')) : null))));
}
