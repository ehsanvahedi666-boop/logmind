// Findings explorer, RCA, history, reports, settings, about/diagnostics.
import { h, icon, toast, dialog, copyText, fmtBytes } from '../dom.js';
import { t, num, fmtDate, setLang } from '../i18n.js';
import { call, isDesktop, pickSavePath } from '../api.js';
import { state, emit, selectFinding, loadSettings, loadAnalysis } from '../store.js';
import { sevBadge, confChip, roleChip, loc, noAnalysis, emptyState, errorBox, sevCounts, toggle, download, base64ToBytes } from './common.js';
import { inspector, filterBar, findingsTable } from './workspace.js';

/* ---------------- Findings explorer ---------------- */
export function findingsView(go) {
  const a = state.analysis;
  if (!a) return noAnalysis(go);
  const filters = h('div', {}); const table = h('div', { class: 'panel-body' }); const insp = h('div', { class: 'panel' });
  const render = () => {
    filters.replaceChildren(filterBar(() => emit('filters'), { showFile: true }));
    table.replaceChildren(findingsTable((f) => selectFinding(f, { jump: false })));
    insp.replaceChildren(h('div', { class: 'panel-head' }, h('span', { class: 'title' }, t('ws.inspector'))), inspector(state.finding, go));
  };
  const el = h('div', { class: 'ws', style: { gridTemplateColumns: 'minmax(0,1fr) var(--inspector)' } },
    h('div', { class: 'panel' },
      h('div', { class: 'page-head', style: { padding: '20px 20px 0', marginBottom: '12px' } }, h('div', { class: 'grow' }, h('h1', { style: { fontSize: 'var(--fs-xl)', margin: 0 } }, t('nav.findings')), h('p', { class: 'small' }, a.title)),
        h('div', { class: 'row', style: { gap: '20px' } }, sevCounts(a.summary))),
      filters, table),
    insp);
  render();
  el._onState = (topic) => { if (['finding', 'filters'].includes(topic)) render(); };
  return el;
}

/* ---------------- RCA ---------------- */
export function rcaView(go) {
  const a = state.analysis;
  if (!a) return noAnalysis(go);
  const byId = new Map(a.findings.map((f) => [f.id, f]));
  const open = (f) => { selectFinding(f); state.inspectorTab = 'rca'; go('#/workspace'); };
  const node = (f, isRoot, reason) => h('div', { class: `node ${isRoot ? 'root' : ''} ${f.severity}` },
    h('div', { class: 'body', tabindex: '0', onClick: () => open(f), onKeydown: (e) => { if (e.key === 'Enter') open(f); } },
      h('div', { class: 'row wrap', style: { gap: '6px' } }, roleChip(f.role), sevBadge(f.severity), confChip(f.confidence), h('span', { class: 'ttl' }, f.title)),
      h('div', { class: 'xs mono faint ltr' }, loc(f)),
      reason ? h('div', { class: 'reason' }, reason) : null));
  const chains = a.chains.map((c) => {
    const root = byId.get(c.root_finding);
    const members = c.members.map((id) => byId.get(id)).filter(Boolean).filter((f) => f.id !== c.root_finding);
    const body = h('div', { class: 'chain-body' }, root ? node(root, true, root.root_cause || root.explanation) : null, members.map((m, i) => node(m, false, c.reasoning[i + 1] || c.reasoning[i] || '')));
    let expanded = true;
    const head = h('div', { class: 'chain-head', tabindex: '0', role: 'button', 'aria-expanded': 'true', onClick: () => { expanded = !expanded; body.classList.toggle('hidden', !expanded); head.setAttribute('aria-expanded', String(expanded)); } },
      h('span', { class: 'chip conf-low mono' }, c.id), h('b', { class: 'grow' }, c.title), h('span', { class: 'small muted' }, t('rca.members', { n: num(members.length) })), confChip(c.confidence));
    return h('div', { class: 'chain', 'data-testid': 'chain' }, head, body);
  });
  const independent = a.findings.filter((f) => !f.chain_id && f.severity !== 'info' && (f.role === 'independent' || f.role === 'primary'));
  return h('div', { class: 'page' }, h('div', { class: 'page-narrow' },
    h('div', { class: 'page-head' }, h('div', { class: 'grow' }, h('h1', {}, t('rca.title')), h('p', {}, t('rca.sub')))),
    h('div', { class: 'callout small', style: { marginBottom: '16px' } }, t('rca.legend')),
    chains.length ? chains : emptyState('tree', t('rca.empty')),
    independent.length ? [h('h2', {}, `${t('rca.independent')} (${num(independent.length)})`), h('div', { class: 'chain' }, h('div', { class: 'chain-body' }, independent.slice(0, 200).map((f) => node(f, false, ''))))] : null));
}

/* ---------------- History ---------------- */
export function historyView(go) {
  const q = h('input', { class: 'input', placeholder: t('c.search'), 'aria-label': t('c.search') });
  const list = h('div', {});
  const load = async () => {
    try {
      const rows = await call('v1.history_list', { query: q.value, limit: 500 });
      list.replaceChildren(rows.length ? h('table', { class: 'table', 'data-testid': 'history' },
        h('thead', {}, h('tr', {}, ['hist.col.title', 'hist.col.date', 'hist.col.files', 'hist.col.findings', 'hist.col.max'].map((k) => h('th', {}, t(k))), h('th', {}))),
        h('tbody', {}, rows.map((r) => h('tr', { class: 'click', tabindex: '0', onClick: () => go(`#/workspace/${r.id}`), onKeydown: (e) => { if (e.key === 'Enter') go(`#/workspace/${r.id}`); } },
          h('td', {}, h('div', {}, r.title), h('div', { class: 'xs faint ltr' }, `${r.input_summary} · ${r.duration_ms} ms`)), h('td', { class: 'muted' }, fmtDate(r.created_at)),
          h('td', {}, num(r.file_count)), h('td', {}, num(r.finding_count)), h('td', {}, r.max_severity ? sevBadge(r.max_severity) : '—'),
          h('td', {}, h('button', { class: 'btn btn-sm btn-ghost btn-icon', 'aria-label': t('c.delete'), title: t('c.delete'), onClick: async (e) => {
            e.stopPropagation();
            if (!(await dialog({ title: t('c.delete'), body: h('p', {}, t('hist.delete_q')), actions: [{ label: t('c.cancel'), value: false }, { label: t('c.delete'), value: true, class: 'btn-danger' }] }))) return;
            await call('v1.history_delete', { id: r.id });
            if (state.analysis?.id === r.id) { state.analysis = null; state.finding = null; emit('cleared'); }
            load();
          } }, icon('trash')))))))
        : emptyState('history', t('hist.empty')));
    } catch (e) { list.replaceChildren(errorBox(e, load)); }
  };
  let deb; q.addEventListener('input', () => { clearTimeout(deb); deb = setTimeout(load, 200); });
  const purge = async () => {
    const inp = h('input', { class: 'input ltr', autofocus: true, 'aria-label': 'PURGE' });
    const ok = await dialog({ title: t('hist.purge'), body: h('div', { class: 'col' }, h('p', { class: 'prose' }, t('hist.purge_q')), inp),
      actions: [{ label: t('c.cancel'), value: false }, { label: t('hist.purge'), value: true, class: 'btn-danger', run: () => inp.value === 'PURGE' }] });
    if (!ok) return;
    try { await call('v1.history_purge', { confirm: 'PURGE' }); state.analysis = null; state.finding = null; emit('cleared'); toast(t('hist.purged'), 'ok'); load(); }
    catch (e) { toast(e.message, 'error'); }
  };
  load();
  return h('div', { class: 'page' }, h('div', { class: 'page-narrow' },
    h('div', { class: 'page-head' }, h('div', { class: 'grow' }, h('h1', {}, t('hist.title')), h('p', {}, t('hist.sub'))), h('button', { class: 'btn btn-danger', onClick: purge }, icon('trash'), t('hist.purge'))),
    h('div', { class: 'search', style: { marginBottom: '12px' } }, icon('search'), q), list));
}

/* ---------------- Reports ---------------- */
export function reportsView(go) {
  const a = state.analysis;
  if (!a) return noAnalysis(go);
  const opts = { include_code_context: true, include_info: false, min_severity: 'info' };
  let format = 'html';
  const frame = h('iframe', { sandbox: '', title: t('rep.title'), style: { width: '100%', height: '100%', border: '0', background: '#fff', borderRadius: '8px' } });
  const pre = h('pre', { class: 'ctx ltr hidden', style: { height: '100%', margin: 0 } });
  const note = h('div', { class: 'muted small hidden' });
  const preview = async () => {
    try {
      const r = await call('v1.report_render', { id: a.id, format, options: opts });
      frame.classList.toggle('hidden', format !== 'html'); pre.classList.toggle('hidden', format === 'html' || format === 'pdf'); note.classList.toggle('hidden', format !== 'pdf');
      if (format === 'html') frame.srcdoc = r.content;
      else if (format === 'pdf') note.textContent = `PDF · ${fmtBytes(Math.floor(r.base64.length * 3 / 4))} — use “${t('rep.save')}” to export.`;
      else pre.textContent = r.content;
      return r;
    } catch (e) { toast(e.message, 'error'); return null; }
  };
  const save = async () => {
    const name = `logmind-${a.id}.${format}`;
    if (isDesktop) {
      const path = await pickSavePath(name, format);
      if (!path) return;
      try { const r = await call('v1.report_save', { id: a.id, format, options: opts, path }); toast(t('rep.saved', { path: r.saved }), 'ok', 6000); }
      catch (e) { toast(e.message, 'error', 7000); }
    } else {
      const r = await call('v1.report_render', { id: a.id, format, options: opts });
      if (format === 'pdf') download(name, new Blob([base64ToBytes(r.base64)], { type: 'application/pdf' }));
      else download(name, r.content, r.mime);
      toast(t('rep.downloaded'), 'ok');
    }
  };
  const fmtSeg = h('div', { class: 'seg' }, ['html', 'pdf', 'json', 'txt'].map((f) => h('button', { 'aria-pressed': String(f === format), onClick: (e) => {
    format = f; for (const b of e.target.parentElement.children) b.setAttribute('aria-pressed', String(b === e.target)); preview();
  } }, f.toUpperCase())));
  preview();
  return h('div', { class: 'page', style: { display: 'flex', flexDirection: 'column' } },
    h('div', { class: 'page-head' }, h('div', { class: 'grow' }, h('h1', {}, t('rep.title')), h('p', {}, t('rep.sub'))),
      h('button', { class: 'btn btn-primary', onClick: save, 'data-testid': 'save-report' }, icon('download'), t('rep.save'))),
    h('div', { class: 'row wrap', style: { gap: '20px', marginBottom: '16px' } },
      h('div', { class: 'row' }, h('span', { class: 'small muted' }, t('rep.format')), fmtSeg),
      h('label', { class: 'row small' }, toggle(opts.include_code_context, (v) => { opts.include_code_context = v; preview(); }, t('rep.ctx')), t('rep.ctx')),
      h('label', { class: 'row small' }, toggle(opts.include_info, (v) => { opts.include_info = v; preview(); }, t('rep.info')), t('rep.info'))),
    h('div', { style: { flex: '1', minHeight: '400px' } }, frame, pre, note));
}

/* ---------------- Settings ---------------- */
const DEFAULT_URL = { ollama: 'http://127.0.0.1:11434', openai_compatible: '', anthropic: 'https://api.anthropic.com' };
export function settingsView() {
  const s = structuredClone(state.settings);
  const field = (label, control, hint) => h('div', { class: 'field' }, h('label', {}, label), control, hint ? h('div', { class: 'hint' }, hint) : null);
  const row = (label, control, hint) => h('div', { class: 'row', style: { justifyContent: 'space-between', marginBottom: '14px' } }, h('div', {}, h('div', {}, label), hint ? h('div', { class: 'xs faint' }, hint) : null), control);
  const seg = (opts, val, set) => h('div', { class: 'seg' }, opts.map(([v, l]) => h('button', { 'aria-pressed': String(v === val), onClick: (e) => { set(v); for (const b of e.target.parentElement.children) b.setAttribute('aria-pressed', String(b === e.target)); } }, l)));
  const numIn = (val, min, max, set) => { const i = h('input', { class: 'input', type: 'number', min, max, value: val, style: { width: '90px' } }); i.addEventListener('input', () => set(Number(i.value))); return i; };

  const aiBox = h('div', {});
  const renderAi = () => {
    const ai = s.ai; const p = ai.provider;
    const prov = h('select', { class: 'input select', 'aria-label': t('set.provider'), 'data-testid': 'provider' }, ['offline', 'ollama', 'openai_compatible', 'anthropic'].map((v) => h('option', { value: v }, t(`set.p.${v}`))));
    prov.value = p;
    prov.addEventListener('change', () => { ai.provider = prov.value; ai.base_url = ''; ai.model = ''; renderAi(); });
    const url = h('input', { class: 'input ltr', value: ai.base_url, placeholder: DEFAULT_URL[p] || 'https://…' }); url.addEventListener('input', () => { ai.base_url = url.value.trim(); });
    const model = h('input', { class: 'input ltr', value: ai.model, placeholder: { ollama: 'llama3.2:3b', anthropic: 'claude-opus-5-5', openai_compatible: 'model name' }[p] || '' }); model.addEventListener('input', () => { ai.model = model.value.trim(); });
    const key = h('input', { class: 'input ltr', type: 'password', autocomplete: 'off', placeholder: state.aiStatus?.has_key && state.aiStatus.provider === p ? '•••••••• (stored)' : '' });
    aiBox.replaceChildren(
      field(t('set.provider'), prov),
      p !== 'offline' ? [
        field(t('set.base_url'), url), field(t('set.model'), model),
        p === 'ollama' ? h('div', { class: 'callout small', style: { marginBottom: '14px' } }, t('set.local_hint')) : null,
        p !== 'ollama' ? field(t('set.key'), h('div', { class: 'row' }, key,
          h('button', { class: 'btn', onClick: async () => { if (!key.value) return; try { await call('v1.ai_set_key', { provider: p, key: key.value }); key.value = ''; toast(t('set.key_saved'), 'ok'); await loadSettings(); } catch (e) { toast(e.message, 'error', 7000); } } }, t('set.key_save')),
          h('button', { class: 'btn btn-ghost', onClick: async () => { try { await call('v1.ai_clear_key', { provider: p }); toast(t('set.key_cleared'), 'ok'); await loadSettings(); } catch (e) { toast(e.message, 'error'); } } }, t('set.key_clear'))), t('set.key_hint')) : null,
        row(t('set.consent'), toggle(ai.consent_remote, (v) => { ai.consent_remote = v; }, t('set.consent')), t('set.consent_hint')),
      ] : h('div', { class: 'callout small' }, t('ai.offline')));
  };
  renderAi();
  const save = async () => {
    try {
      await call('v1.settings_set', s);
      state.settings = s; setLang(s.language); applyTheme(s.theme);
      await loadSettings();
      toast(t('set.saved'), 'ok'); emit('lang');
    } catch (e) { toast(e.message, 'error', 7000); }
  };
  return h('div', { class: 'page' }, h('div', { class: 'page-narrow', style: { maxWidth: '760px' } },
    h('div', { class: 'page-head' }, h('div', { class: 'grow' }, h('h1', {}, t('set.title'))), h('button', { class: 'btn btn-primary', onClick: save, 'data-testid': 'save-settings' }, icon('check'), t('set.save'))),
    h('div', { class: 'card' }, h('h3', {}, t('set.appearance')),
      row(t('set.theme'), seg([['dark', t('set.dark')], ['light', t('set.light')], ['system', t('set.system')]], s.theme, (v) => { s.theme = v; applyTheme(v); })),
      row(t('set.language'), seg([['en', 'English'], ['fa', 'فارسی']], s.language, (v) => { s.language = v; }))),
    h('div', { class: 'card', style: { marginTop: '12px' } }, h('h3', {}, t('set.privacy')),
      row(t('set.store_ctx'), toggle(s.store_code_context, (v) => { s.store_code_context = v; }, t('set.store_ctx')), t('set.store_ctx_hint')),
      row(t('set.retention'), numIn(s.retention_days, 0, 3650, (v) => { s.retention_days = v; }), t('set.retention_hint'))),
    h('div', { class: 'card', style: { marginTop: '12px' } }, h('h3', {}, t('set.perf')),
      row(t('set.threads'), numIn(s.analysis_threads, 1, 16, (v) => { s.analysis_threads = v; }), t('set.threads_hint'))),
    h('div', { class: 'card', style: { marginTop: '12px' } }, h('h3', {}, t('set.ai')), aiBox)));
}

export function applyTheme(theme) {
  const dark = theme === 'system' ? !window.matchMedia('(prefers-color-scheme: light)').matches : theme !== 'light';
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
}

/* ---------------- About ---------------- */
export function aboutView() {
  const sys = h('div', {}, h('div', { class: 'skel', style: { height: '160px' } }));
  const matrix = h('div', {});
  let info = null;
  call('v1.system_info').then((s) => {
    info = s;
    sys.replaceChildren(h('dl', { class: 'kv', style: { gridTemplateColumns: '220px 1fr' } },
      [[t('about.version'), `${s.app_version} (API ${s.api_version})`], [t('about.mode'), isDesktop ? 'Desktop (Tauri / WebView)' : 'Development bridge (browser)'],
        [t('about.system'), `${s.os} / ${s.arch}`], [t('about.threads'), `${s.cpu_threads} / ${s.analysis_threads}`], [t('about.mem'), s.process_rss_bytes != null ? fmtBytes(s.process_rss_bytes) : 'n/a'],
        [t('about.data'), s.data_dir], [t('about.db'), fmtBytes(s.db_bytes)], [t('about.network'), s.network], [t('about.telemetry'), s.telemetry],
        ['Analyzers', s.analyzers.join(', ')], ['Languages', s.languages.join(', ')], ['Failure signatures', String(s.signatures)]]
        .flatMap(([k, v]) => [h('dt', {}, k), h('dd', { class: 'ltr', style: { textAlign: 'start' } }, v)])));
  }).catch((e) => sys.replaceChildren(errorBox(e)));
  call('v1.support_matrix').then((m) => {
    const rows = Array.isArray(m) ? m : m.rows || [];
    matrix.replaceChildren(h('table', { class: 'table ltr', 'data-testid': 'matrix' }, h('thead', {}, h('tr', {}, [t('about.format'), t('about.ext'), 'Level', t('about.cap'), t('about.lim')].map((x) => h('th', {}, x)))),
      h('tbody', {}, rows.map((r) => h('tr', {}, h('td', {}, h('b', {}, r.format)), h('td', { class: 'mono xs' }, r.extensions), h('td', {}, r.level ? h('span', { class: 'chip conf-high' }, r.level) : ''), h('td', { class: 'small' }, r.capabilities), h('td', { class: 'small muted' }, r.limitations))))));
  }).catch((e) => matrix.replaceChildren(errorBox(e)));
  return h('div', { class: 'page' }, h('div', { class: 'page-narrow' },
    h('div', { class: 'page-head' }, icon('logo', 'hero-mark'), h('div', { class: 'grow' }, h('h1', {}, 'LogMind'), h('p', {}, t('about.title'))),
      h('button', { class: 'btn', onClick: async () => { if (info && await copyText(JSON.stringify(info, null, 2))) toast(t('c.copied'), 'ok'); } }, icon('copy'), t('about.copy'))),
    h('div', { class: 'card' }, sys),
    h('h2', {}, t('about.matrix')), matrix,
    h('p', { class: 'xs faint', style: { marginTop: '24px' } }, 'Fonts: Inter, JetBrains Mono, Vazirmatn — SIL Open Font License 1.1. Parsers: tree-sitter grammars (MIT).')));
}

export { loadAnalysis };
