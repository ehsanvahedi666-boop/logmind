// Analysis workspace: file tree · source/log viewer + findings table · inspector.
import { h, icon, toast, copyText, clear, fmtBytes } from '../dom.js';
import { t, num } from '../i18n.js';
import { state, filteredFindings, countsBySeverity, selectFinding, selectFile, getSource, emit, SEVERITIES } from '../store.js';
import { createViewer, langKey } from '../viewer.js';
import { sevBadge, confChip, roleChip, loc, noAnalysis, emptyState, errorBox, findingAsText } from './common.js';
import { reviewFix, fixHistory } from './fix.js';

const MAX_ROWS = 1500;

/* ---------------- Inspector ---------------- */

function kvRow(k, v) { return v || v === 0 ? [h('dt', {}, k), h('dd', {}, v)] : []; }

function overviewTab(f) {
  const steps = f.fix_steps?.length ? f.fix_steps : (f.recommended_fix ? [f.recommended_fix] : []);
  const win = f.evidence.filter((e) => e.kind === 'windows_code' || e.kind === 'windows_event' || e.kind === 'detail');
  return h('div', { class: 'col', style: { gap: '20px' } },
    f.explanation ? h('div', {}, h('div', { class: 'section-title' }, t('f.explanation')), h('p', { class: 'lead-prose' }, f.explanation)) : null,
    f.code_context ? h('div', {}, h('div', { class: 'section-title' }, t('f.code')), h('pre', { class: 'ctx ltr' }, f.code_context)) : null,
    win.length ? h('div', {}, h('div', { class: 'section-title' }, icon('windows'), t('f.windows')), h('div', { class: 'col', style: { gap: '4px' } }, win.map((e) => h('div', { class: 'small ltr', style: { textAlign: 'start' } }, e.text)))) : null,
    steps.length ? h('div', {}, h('div', { class: 'section-title' }, t('f.steps')), h('ol', { class: 'steps', 'data-testid': 'fix-steps' }, steps.map((x) => h('li', {}, x)))) : null,
    f.fix ? h('div', { class: 'fixbox' }, icon('wrench'), h('div', { class: 'grow small' }, t('f.auto_fix')), h('button', { class: 'btn btn-primary btn-sm', onClick: () => reviewFix(f) }, t('fix.review'))) : null,
    f.direct_cause || f.root_cause || f.impact ? h('div', { class: 'causes' },
      f.direct_cause ? h('div', { class: 'cause' }, h('div', { class: 'section-title' }, t('f.direct')), h('p', { class: 'prose' }, f.direct_cause)) : null,
      f.root_cause ? h('div', { class: 'cause' }, h('div', { class: 'section-title' }, t('f.root')), h('p', { class: 'prose' }, f.root_cause)) : null,
      f.impact ? h('div', { class: 'cause' }, h('div', { class: 'section-title' }, t('f.impact')), h('p', { class: 'prose' }, f.impact)) : null) : null,
    h('div', {}, h('div', { class: 'section-title' }, t('f.meta')), h('dl', { class: 'kv' },
      kvRow(t('f.id'), h('span', { class: 'mono ltr' }, f.id)), kvRow(t('f.rule'), h('span', { class: 'mono ltr' }, f.rule_id)),
      kvRow(t('f.category'), f.category), kvRow(t('f.source'), t(`src.${f.source}`)), kvRow(t('f.status'), t(`vs.${f.verification_status}`)),
      kvRow(t('f.verify'), f.verification_method))));
}

function evidenceTab(f, go) {
  if (!f.evidence.length) return h('div', { class: 'muted' }, '—');
  return h('div', { class: 'col' }, f.evidence.map((e) => {
    const linkable = e.file && state.analysis.files.some((x) => x.path === e.file);
    return h('div', { class: `ev ${linkable ? 'link' : ''}`, tabindex: linkable ? '0' : null, onClick: linkable ? () => { state.jump = { file: e.file, line: e.line || 1, sev: f.severity }; state.file = e.file; if (location.hash.startsWith('#/workspace')) emit('file'); else go('#/workspace'); } : null },
      h('span', { class: 'chip conf-low' }, e.kind), h('div', { class: 't grow' }, h('div', { class: 'ltr' }, e.text), e.file ? h('div', { class: 'xs faint ltr' }, `${e.file}${e.line ? `:${e.line}` : ''}`) : null));
  }));
}

export function rcaTab(f) {
  const a = state.analysis;
  const chain = f.chain_id ? a.chains.find((c) => c.id === f.chain_id) : null;
  const related = f.related.map((id) => a.findings.find((x) => x.id === id)).filter(Boolean);
  return h('div', { class: 'col', style: { gap: '14px' } },
    h('div', { class: 'row' }, roleChip(f.role) || h('span', { class: 'chip conf-low' }, t('role.independent'))),
    chain ? h('div', { class: 'callout' }, h('div', { class: 'section-title' }, `${chain.id} · ${t('rca.conf')}: ${t(`conf.${chain.confidence}`)}`), h('div', {}, chain.title),
      h('ul', { class: 'small muted', style: { margin: '6px 0 0', paddingInlineStart: '18px' } }, chain.reasoning.map((r) => h('li', {}, r)))) : null,
    related.length ? h('div', {}, h('div', { class: 'section-title' }, t('f.related')), h('div', { class: 'col' }, related.map((r) => h('div', { class: 'ev link', tabindex: '0', onClick: () => selectFinding(r) },
      roleChip(r.role) || h('span', { class: 'chip conf-low' }, r.role), h('div', { class: 't grow' }, h('div', {}, r.title), h('div', { class: 'xs faint ltr' }, loc(r))))))) : null,
    !chain && !related.length ? h('div', { class: 'muted small' }, t('rca.empty')) : null);
}

function fixTab(f) {
  const fixes = state.fixes.filter((x) => x.finding_id === f.id);
  return h('div', { class: 'col', style: { gap: '14px' } },
    f.fix ? h('div', { class: 'col' }, h('div', {}, f.fix.description), f.fix.side_effects ? h('div', { class: 'small muted' }, `${t('fix.side')}: ${f.fix.side_effects}`) : null,
      h('div', { class: 'row' }, h('button', { class: 'btn btn-primary', onClick: () => reviewFix(f), 'data-testid': 'review-fix' }, icon('wrench'), t('fix.review'))))
      : h('div', { class: 'callout' }, t('fix.none')),
    f.recommended_fix && !f.fix ? h('div', { class: 'small' }, f.recommended_fix) : null,
    fixHistory(fixes));
}

export function inspector(f, go, { tab } = {}) {
  if (!f) return h('div', { class: 'panel-body' }, emptyState('info', t('ws.no_finding')));
  const tabs = ['details', 'evidence', 'rca', 'fix'];
  const current = tabs.includes(tab || state.inspectorTab) ? (tab || state.inspectorTab) : 'details';
  const body = h('div', { class: 'insp' });
  const render = (name) => {
    state.inspectorTab = name;
    tabBar.querySelectorAll('button').forEach((b) => b.setAttribute('aria-selected', String(b.dataset.tab === name)));
    clear(body).append({ details: overviewTab, evidence: (x) => evidenceTab(x, go), rca: rcaTab, fix: fixTab }[name](f));
  };
  const head = h('div', { class: `issue-head ${f.severity}` },
    h('div', { class: 'row wrap', style: { gap: '6px' } }, sevBadge(f.severity), confChip(f.confidence), roleChip(f.role), h('span', { class: 'chip conf-low' }, f.category)),
    h('h2', {}, f.title), h('div', { class: 'loc ltr' }, loc(f)),
    h('div', { class: 'row actions' },
      h('button', { class: 'btn btn-sm', onClick: () => { selectFinding(f); go('#/workspace'); }, title: t('f.jump') }, icon('arrow', 'flip'), t('f.jump')),
      h('button', { class: 'btn btn-sm btn-ghost', onClick: async () => { if (await copyText(findingAsText(f))) toast(t('c.copied'), 'ok'); } }, icon('copy'), t('f.copy'))));
  const tabBar = h('div', { class: 'tabs', role: 'tablist' }, tabs.map((n) => h('button', { role: 'tab', 'data-tab': n, 'aria-selected': String(n === current), onClick: () => render(n) }, t(`tab.${n}`))));
  const wrap = h('div', { class: 'panel-body insp-wrap' }, head, tabBar, body);
  render(current);
  return wrap;
}

/* ---------------- Findings table ---------------- */

export function filterBar(onChange, { showFile = false } = {}) {
  const a = state.analysis; const f = state.filters;
  const counts = countsBySeverity(a.findings.filter((x) => !f.file || x.file === f.file));
  const search = h('input', { class: 'input', placeholder: t('f.filter'), value: f.q, 'aria-label': t('f.filter'), 'data-testid': 'filter' });
  let deb;
  search.addEventListener('input', () => { clearTimeout(deb); deb = setTimeout(() => { f.q = search.value; onChange(); }, 120); });
  const roles = ['', 'root_cause', 'primary', 'secondary', 'symptom', 'independent'];
  const cats = ['', ...new Set(a.findings.map((x) => x.category))];
  const sel = (opts, val, label, set) => {
    const s = h('select', { class: 'input select', 'aria-label': label, style: { height: '24px', fontSize: '12px' } }, opts.map(([v, l]) => h('option', { value: v }, l)));
    s.value = val; s.addEventListener('change', () => { set(s.value); onChange(); }); return s;
  };
  return h('div', { class: 'filters' },
    SEVERITIES.map((s) => h('button', { class: `sevf ${s}`, 'aria-pressed': String(f.sev.has(s)), 'data-sev': s, onClick: (e) => {
      if (e.shiftKey || e.altKey) { f.sev = new Set([s]); } else if (f.sev.has(s)) f.sev.delete(s); else f.sev.add(s);
      onChange();
    }, title: 'Shift+click: only this severity' }, h('span', { class: 'dot-sev' }), t(`sev.${s}`), h('span', { class: 'n' }, num(counts[s])))),
    h('div', { class: 'search grow', style: { minWidth: '140px' } }, icon('search'), search),
    sel(roles.map((r) => [r, r ? t(`role.${r}`) : t('f.any_role')]), f.role, t('f.role'), (v) => { f.role = v; }),
    sel(cats.map((c) => [c, c || t('f.any_category')]), f.category, t('f.category'), (v) => { f.category = v; }),
    showFile && f.file ? h('button', { class: 'chip conf-low', onClick: () => { f.file = ''; onChange(); } }, `${f.file} ✕`) : null);
}

export function findingsTable(onSelect) {
  const list = filteredFindings();
  const a = state.analysis;
  if (!a.findings.filter((x) => x.severity !== 'info').length && !list.length) return emptyState('check', t('f.clean'));
  if (!list.length) return emptyState('search', t('f.none'));
  const th = (key, label) => h('th', { 'aria-sort': state.sort.key === key ? (state.sort.dir === 'asc' ? 'ascending' : 'descending') : null, style: { cursor: 'pointer' }, onClick: () => {
    if (state.sort.key === key) state.sort.dir = state.sort.dir === 'asc' ? 'desc' : 'asc'; else { state.sort.key = key; state.sort.dir = key === 'location' ? 'asc' : 'desc'; }
    emit('filters');
  } }, label);
  const rows = list.slice(0, MAX_ROWS).map((f) => h('tr', { class: `frow ${f.severity}`, tabindex: '0', 'aria-selected': String(state.finding?.id === f.id), 'data-id': f.id, onClick: () => onSelect(f), onKeydown: (e) => { if (e.key === 'Enter') onSelect(f); } },
    h('td', {}, sevBadge(f.severity)),
    h('td', { class: 'ttl' }, h('div', { class: 'row wrap', style: { gap: '6px' } }, roleChip(f.role), h('span', {}, f.title)), h('span', { class: 'rule ltr' }, f.rule_id)),
    h('td', { class: 'loc ltr' }, loc(f)),
    h('td', {}, confChip(f.confidence))));
  return h('table', { class: 'ftable', 'data-testid': 'findings' },
    h('thead', {}, h('tr', {}, th('severity', t('f.severity')), th('title', t('f.col.title')), th('location', t('f.col.location')), th('confidence', t('f.col.conf')))),
    h('tbody', {}, rows),
    list.length > MAX_ROWS ? h('tfoot', {}, h('tr', {}, h('td', { colspan: '4', class: 'muted' }, `${num(list.length - MAX_ROWS)} more — refine the filters.`))) : null);
}

/* ---------------- File tree ---------------- */

function buildTree(files) {
  const root = { name: '', children: new Map(), file: null };
  for (const f of files) {
    const parts = f.path.split('/');
    let n = root;
    parts.forEach((p, i) => {
      if (!n.children.has(p)) n.children.set(p, { name: p, children: new Map(), file: null, path: parts.slice(0, i + 1).join('/') });
      n = n.children.get(p);
    });
    n.file = f;
  }
  return root;
}

const collapsed = new Set();
function fileTree() {
  const a = state.analysis;
  const counts = new Map(); const maxSev = new Map();
  const rank = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  for (const f of a.findings) {
    if (f.severity === 'info') continue;
    counts.set(f.file, (counts.get(f.file) || 0) + 1);
    if ((rank[f.severity] ?? 0) > (rank[maxSev.get(f.file)] ?? -1)) maxSev.set(f.file, f.severity);
  }
  const out = h('div', { class: 'tree', role: 'tree', 'aria-label': t('ws.files') });
  const walk = (node, depth) => {
    const kids = [...node.children.values()].sort((x, y) => (!!x.file - !!y.file) || x.name.localeCompare(y.name));
    for (const k of kids) {
      if (k.file && !k.children.size) {
        const c = counts.get(k.file.path);
        out.append(h('div', { class: `tree-item ${maxSev.get(k.file.path) || ''}`, role: 'treeitem', tabindex: '0', style: { '--depth': depth }, 'aria-selected': String(state.file === k.file.path), title: `${k.file.path} · ${k.file.kind} · ${fmtBytes(k.file.size)}`,
          onClick: () => selectFile(k.file.path), onKeydown: (e) => { if (e.key === 'Enter') selectFile(k.file.path); } },
          icon('file'), h('span', { class: 'name ltr' }, k.name), c ? h('span', { class: 'count' }, num(c)) : null));
      } else {
        const open = !collapsed.has(k.path);
        out.append(h('div', { class: 'tree-item', role: 'treeitem', tabindex: '0', style: { '--depth': depth }, 'aria-expanded': String(open),
          onClick: () => { if (open) collapsed.add(k.path); else collapsed.delete(k.path); emit('tree'); } }, icon('chev', 'chev'), icon('folder'), h('span', { class: 'name ltr' }, k.name)));
        if (open) walk(k, depth + 1);
      }
    }
  };
  walk(buildTree(a.files), 0);
  return out;
}

/* ---------------- Workspace view ---------------- */

let viewerApi = null;
let errorsOnly = false;

export function workspaceView(go) {
  const a = state.analysis;
  if (!a) return noAnalysis(go);
  const viewerHost = h('div', { class: 'panel', style: { minHeight: '0' } });
  const findingsHost = h('div', { class: 'panel-body' });
  const filtersHost = h('div', {});
  const inspHost = h('div', { class: 'panel', 'aria-label': t('ws.inspector') });
  const treeHost = h('div', { class: 'panel-body' });

  async function renderViewer() {
    const file = state.file;
    const info = a.files.find((x) => x.path === file);
    viewerApi = null;
    if (!info) { viewerHost.replaceChildren(h('div', { class: 'viewer-empty' }, t('ws.no_file'))); return; }
    const head = h('div', { class: 'panel-head' }, icon('file'), h('span', { class: 'ltr grow', style: { overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' } }, info.path),
      h('span', { class: 'xs faint' }, `${info.language || info.kind} · ${info.encoding} · ${num(info.lines)} lines · ${fmtBytes(info.size)}`));
    viewerHost.replaceChildren(head, h('div', { class: 'viewer' }, h('div', { class: 'skel', style: { height: '100%', margin: '12px' } })));
    try {
      const src = await getSource(file);
      if (state.file !== file) return;
      if (!src.is_text) { viewerHost.replaceChildren(head, h('div', { class: 'viewer-empty' }, t('ws.binary'))); return; }
      const markers = new Map();
      for (const f of a.findings) {
        if (f.file !== file || !f.line) continue;
        const m = markers.get(f.line) || { sev: f.severity, titles: [] };
        const rank = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
        if (rank[f.severity] > rank[m.sev]) m.sev = f.severity;
        m.titles.push(`[${f.severity}] ${f.title}`); markers.set(f.line, m);
      }
      const lang = langKey(src);
      viewerApi = createViewer({ text: src.text, lang, markers, onLineClick: (line) => {
        const f = a.findings.find((x) => x.file === file && x.line === line);
        if (f) selectFinding(f, { jump: false });
      } });
      const tools = h('div', { class: 'row' },
        lang === 'log' ? h('label', { class: 'row small muted' }, (() => { const c = h('input', { type: 'checkbox' }); c.checked = errorsOnly; c.addEventListener('change', () => { errorsOnly = c.checked; viewerApi.setErrorsOnly(errorsOnly); }); return c; })(), t('ws.errors_only')) : null);
      head.append(tools);
      const notes = [src.changed_since_analysis && h('div', { class: 'callout warnc small', style: { margin: '6px' } }, t('ws.changed')), src.truncated && h('div', { class: 'callout warnc small', style: { margin: '6px' } }, t('ws.truncated'))];
      viewerHost.replaceChildren(head, ...notes.filter(Boolean), viewerApi.el);
      if (errorsOnly && lang === 'log') viewerApi.setErrorsOnly(true);
      const f = state.finding; const j = state.jump; state.jump = null;
      requestAnimationFrame(() => { if (j && j.file === file) viewerApi.scrollToLine(j.line, 0, 0, j.sev); else if (f && f.file === file) viewerApi.scrollToLine(f.line, f.column, f.end_line === f.line ? f.end_column : 0, f.severity); else viewerApi.render(); });
    } catch (e) { viewerHost.replaceChildren(head, h('div', { style: { padding: '16px' } }, errorBox(e, renderViewer))); }
  }

  const onSelect = (f) => { selectFinding(f); };
  const renderFindings = () => {
    filtersHost.replaceChildren(filterBar(() => emit('filters'), { showFile: true }));
    findingsHost.replaceChildren(findingsTable(onSelect));
    const sel = findingsHost.querySelector('tr[aria-selected="true"]');
    if (sel) sel.scrollIntoView({ block: 'nearest' });
  };
  const renderInspector = () => inspHost.replaceChildren(h('div', { class: 'panel-head' }, h('span', { class: 'title' }, t('ws.inspector'))), inspector(state.finding, go));
  const renderTree = () => treeHost.replaceChildren(fileTree());

  // Splitter between viewer and findings table.
  const center = h('div', { class: 'ws-center' });
  const splitter = h('div', { class: 'splitter', role: 'separator', 'aria-orientation': 'horizontal', tabindex: '0' });
  splitter.addEventListener('pointerdown', (e) => {
    splitter.setPointerCapture(e.pointerId);
    const rect = center.getBoundingClientRect();
    const move = (ev) => { const hgt = Math.min(rect.height - 140, Math.max(140, rect.bottom - ev.clientY)); center.style.setProperty('--findings-h', `${hgt}px`); };
    const up = () => { splitter.removeEventListener('pointermove', move); splitter.removeEventListener('pointerup', up); };
    splitter.addEventListener('pointermove', move); splitter.addEventListener('pointerup', up);
  });
  center.append(viewerHost, splitter, h('div', { class: 'panel' }, h('div', { class: 'panel-head' }, h('span', { class: 'title' }, t('ws.findings')),
    h('span', { class: 'xs faint grow' }, `${num(a.findings.length)} · ${a.title}`),
    h('button', { class: 'btn btn-sm btn-ghost btn-icon', title: t('f.prev'), onClick: () => step(-1), 'aria-label': t('f.prev') }, icon('chev', 'up')),
    h('button', { class: 'btn btn-sm btn-ghost btn-icon', title: t('f.next'), onClick: () => step(1), 'aria-label': t('f.next') }, icon('chev'))), filtersHost, findingsHost));

  const el = h('div', { class: 'ws', 'data-testid': 'workspace' },
    h('div', { class: 'panel' }, h('div', { class: 'panel-head' }, h('span', { class: 'title' }, t('ws.files')), h('span', { class: 'xs faint' }, num(a.files.length))), treeHost),
    center, inspHost);

  renderTree(); renderFindings(); renderInspector(); renderViewer();
  let lastFile = state.file;
  el._onState = (topic) => {
    if (topic === 'finding') {
      renderInspector(); renderFindings();
      if (state.file !== lastFile) { lastFile = state.file; renderTree(); renderViewer(); }
      else if (state.finding && viewerApi && state.finding.file === state.file) { const f = state.finding; viewerApi.scrollToLine(f.line, f.column, f.end_line === f.line ? f.end_column : 0, f.severity); }
    } else if (topic === 'file') { lastFile = state.file; renderTree(); renderViewer(); }
    else if (topic === 'filters') renderFindings();
    else if (topic === 'tree') renderTree();
  };
  return el;
}

/** J/K navigation over the filtered list. */
export function step(d) {
  const list = filteredFindings();
  if (!list.length) return;
  const i = list.findIndex((f) => f.id === state.finding?.id);
  const n = i < 0 ? (d > 0 ? 0 : list.length - 1) : Math.min(list.length - 1, Math.max(0, i + d));
  selectFinding(list[n]);
}
