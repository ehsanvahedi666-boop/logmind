// Application shell: router, labelled sidebar, top bar with breadcrumbs and command palette,
// status bar, keyboard shortcuts, drag & drop.
import { h, icon, mount, toast, dialog } from './dom.js';
import { t, setLang, num } from './i18n.js';
import { call, isDesktop, onNativeDrop } from './api.js';
import { state, subscribe, loadSettings, loadAnalysis, cancelJob, emit, selectFinding } from './store.js';
import { welcomeView, dashboardView, analyze, analyzePaths, analyzeBrowserFiles, openPasteDialog, openFiles } from './views/dashboard.js';
import { workspaceView, step } from './views/workspace.js';
import { findingsView, rcaView, historyView, reportsView, settingsView, aboutView, applyTheme } from './views/pages.js';

const GROUPS = [
  ['analyze', [['dashboard', 'home', dashboardView], ['workspace', 'workspace', workspaceView], ['findings', 'list', findingsView], ['rca', 'tree', rcaView]]],
  ['library', [['history', 'history', historyView], ['reports', 'report', reportsView]]],
];
const BOTTOM = [['settings', 'settings', settingsView], ['about', 'info', aboutView]];
const ALL = [...GROUPS.flatMap(([, r]) => r), ...BOTTOM];
const VIEWS = Object.fromEntries([...ALL, ['welcome', null, welcomeView]].map(([k, , v]) => [k, v]));
const NEEDS_ANALYSIS = ['workspace', 'findings', 'rca', 'reports'];

const appEl = document.getElementById('app');
const viewEl = document.getElementById('view');
const railEl = document.getElementById('rail');
const topEl = document.getElementById('topbar');
const statusEl = document.getElementById('status');
let current = null; let currentEl = null; let version = '';

export function go(hash) { if (location.hash === hash) route(); else location.hash = hash; }

function setCollapsed(on) { appEl.classList.toggle('collapsed', on); localStorage.setItem('lm_sidebar', on ? 'c' : 'e'); renderRail(); }

function renderRail() {
  const btn = ([k, ic]) => {
    const badge = k === 'workspace' && state.analysis ? state.analysis.summary.critical + state.analysis.summary.high : 0;
    return h('button', { class: `nav ${NEEDS_ANALYSIS.includes(k) && !state.analysis ? 'faint' : ''}`, 'aria-label': t(`nav.${k}`), 'data-tip': t(`nav.${k}`), 'aria-current': current === k ? 'page' : null, 'data-nav': k, onClick: () => go(`#/${k}`) },
      icon(ic), h('span', { class: 'label' }, t(`nav.${k}`)), badge ? h('span', { class: 'badge' }, num(badge)) : null);
  };
  const collapsed = appEl.classList.contains('collapsed');
  mount(railEl,
    h('div', { class: 'brand-row' }, icon('logo', 'brand'), h('b', {}, 'LogMind'), version ? h('span', { class: 'ver' }, version) : null),
    GROUPS.map(([g, routes]) => [h('div', { class: 'group' }, t(`nav.group.${g}`)), routes.map(btn)]),
    h('div', { class: 'spacer' }),
    BOTTOM.map(btn),
    h('button', { class: 'nav collapse', 'aria-label': t(collapsed ? 'nav.expand' : 'nav.collapse'), 'data-tip': t(collapsed ? 'nav.expand' : 'nav.collapse'), onClick: () => setCollapsed(!collapsed) }, icon('sidebar'), h('span', { class: 'label' }, t(collapsed ? 'nav.expand' : 'nav.collapse'))));
}

function renderTop() {
  const a = state.analysis;
  const page = current === 'welcome' ? 'LogMind' : t(`nav.${current}`);
  mount(topEl,
    h('div', { class: 'crumbs grow' }, h('b', {}, page),
      a && NEEDS_ANALYSIS.includes(current) ? [h('span', { class: 'sep' }, '/'), h('span', { class: 'sub ltr', title: a.title }, a.title)] : null),
    h('button', { class: 'cmd-trigger', onClick: openPalette, 'data-testid': 'cmdk', 'aria-label': t('cmd.trigger') }, icon('search'), h('span', {}, t('cmd.trigger')), h('kbd', {}, 'Ctrl K')),
    current !== 'welcome' ? [
      h('button', { class: 'btn btn-ghost btn-sm', onClick: () => openPasteDialog(go) }, icon('paste'), t('c.paste')),
      h('button', { class: 'btn btn-primary btn-sm', onClick: () => openFiles(go) }, icon('upload'), t('c.open_files'))] : null);
}

function renderStatus() {
  const j = state.job; const a = state.analysis;
  const stage = j ? `${t(`progress.${j.stage}`) || j.stage}${j.total ? ` · ${t('progress.files', { done: num(j.done), total: num(j.total) })}` : ''}` : t('st.ready');
  mount(statusEl,
    h('span', { class: 'row' }, h('span', { class: `dot ${j ? 'busy' : ''}` }), stage),
    j ? h('div', { class: `progress ${j.total ? '' : 'indeterminate'}`, style: { width: '160px' } }, h('i', { style: { width: `${j.total ? Math.round((100 * j.done) / j.total) : 30}%` } })) : null,
    j ? h('button', { class: 'btn btn-sm btn-ghost', onClick: cancelJob, 'data-testid': 'cancel-job' }, icon('stop'), t('c.cancel')) : null,
    a && !j ? h('span', { class: 'muted', style: { overflow: 'hidden', textOverflow: 'ellipsis' } }, `${a.title} · ${t('st.findings', { n: num(a.findings.length) })} · ${t('st.ms', { ms: num(a.duration_ms) })}`) : null,
    h('span', { class: 'grow' }),
    h('span', { class: 'row priv', title: t('set.privacy_note') }, icon('lock'), t('st.private')),
    h('span', { class: 'faint' }, isDesktop ? 'desktop' : 'dev-bridge'));
}

/* ---------- command palette ---------- */
function openPalette() {
  if (document.querySelector('.backdrop')) return;
  const items = [
    ...ALL.map(([k, ic]) => ({ kind: t('cmd.go'), label: t(`nav.${k}`), ic, run: () => go(`#/${k}`) })),
    { kind: t('cmd.action'), label: t('c.open_files'), ic: 'upload', run: () => openFiles(go) },
    { kind: t('cmd.action'), label: t('c.paste'), ic: 'paste', run: () => openPasteDialog(go) },
    { kind: t('cmd.action'), label: t('cmd.theme'), ic: 'moon', run: () => { const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'; state.settings.theme = next; applyTheme(next); call('v1.settings_set', state.settings).catch(() => {}); } },
    ...(state.analysis ? state.analysis.findings.filter((f) => f.severity !== 'info').slice(0, 400).map((f) => ({ kind: t('cmd.finding'), label: `${f.title} — ${f.file}${f.line ? `:${f.line}` : ''}`, ic: 'alert', sev: f.severity, run: () => { selectFinding(f); go('#/workspace'); } })) : []),
  ];
  const input = h('input', { placeholder: t('cmd.placeholder'), 'aria-label': t('cmd.placeholder'), autofocus: true, 'data-testid': 'cmdk-input' });
  const list = h('div', { class: 'palette-list', role: 'listbox' });
  let shown = []; let sel = 0; let closeFn = null;
  const render = () => {
    const q = input.value.trim().toLowerCase();
    shown = items.filter((x) => !q || x.label.toLowerCase().includes(q) || x.kind.toLowerCase().includes(q)).slice(0, 60);
    sel = Math.min(sel, Math.max(0, shown.length - 1));
    list.replaceChildren(...(shown.length ? shown.map((x, i) => h('div', { class: `palette-item ${x.sev || ''}`, role: 'option', 'aria-selected': String(i === sel), onMousemove: () => { if (sel !== i) { sel = i; render(); } }, onClick: () => pick(i) },
      x.sev ? h('span', { class: 'dot-sev' }) : icon(x.ic), h('span', { class: 'lbl' }, x.label), h('span', { class: 'k' }, x.kind))) : [h('div', { class: 'palette-empty' }, t('cmd.empty'))]));
    list.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: 'nearest' });
  };
  const pick = (i) => { const x = shown[i]; if (!x) return; closeFn?.(null); setTimeout(x.run, 0); };
  input.addEventListener('input', () => { sel = 0; render(); });
  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); sel = Math.min(shown.length - 1, sel + 1); render(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); sel = Math.max(0, sel - 1); render(); }
    else if (e.key === 'Enter') { e.preventDefault(); pick(sel); }
  });
  render();
  dialog({ title: t('cmd.title'), body: h('div', {}, h('div', { class: 'palette-input' }, icon('search'), input, h('kbd', {}, 'Esc')), list), onMount: (dlg, close) => { dlg.classList.add('palette'); closeFn = close; input.focus(); } });
}

async function route() {
  const parts = (location.hash || '#/').slice(2).split('/');
  let name = parts[0] || 'dashboard';
  if (!state.settings.first_run_done && name !== 'about') name = 'welcome';
  if (!VIEWS[name]) name = 'dashboard';
  if (name === 'workspace' && parts[1] && state.analysis?.id !== parts[1]) {
    try { await loadAnalysis(decodeURIComponent(parts[1])); } catch (e) { toast(e.message, 'error'); }
  }
  current = name;
  // The workspace needs the width: the navigation recedes there unless the user pinned it.
  const pref = localStorage.getItem('lm_sidebar');
  appEl.classList.toggle('collapsed', pref === 'c' || (!pref && name === 'workspace' && window.innerWidth < 1680));
  renderRail(); renderTop();
  try { currentEl = VIEWS[name](go); }
  catch (e) { console.error(e); currentEl = h('div', { class: 'page' }, h('div', { class: 'callout bad' }, `${t('c.error')}: ${e.message}`)); }
  mount(viewEl, currentEl);
  document.title = `LogMind — ${name === 'welcome' ? 'Welcome' : t(`nav.${name}`)}`;
}

subscribe((topic) => {
  if (topic === 'job') { renderStatus(); return; }
  if (topic === 'analysis' || topic === 'lang' || topic === 'cleared') { renderStatus(); route(); return; }
  if (topic === 'settings') { renderStatus(); renderRail(); renderTop(); return; }
  if (currentEl && currentEl._onState) currentEl._onState(topic);
});

/* ---------- keyboard shortcuts ---------- */
document.addEventListener('keydown', (e) => {
  const mod = e.ctrlKey || e.metaKey;
  if (mod && e.key.toLowerCase() === 'k') { e.preventDefault(); openPalette(); return; }
  if (document.querySelector('.backdrop')) return;
  const inField = /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName);
  if (mod && e.key.toLowerCase() === 'o') { e.preventDefault(); openFiles(go); return; }
  if (mod && e.shiftKey && e.key.toLowerCase() === 'v') { e.preventDefault(); openPasteDialog(go); return; }
  if (mod && e.key.toLowerCase() === 'b') { e.preventDefault(); setCollapsed(!appEl.classList.contains('collapsed')); return; }
  if (inField) { if (e.key === 'Escape') e.target.blur(); return; }
  if (e.key === '/' && document.querySelector('[data-testid="filter"]')) { e.preventDefault(); document.querySelector('[data-testid="filter"]').focus(); }
  else if ((e.key === 'j' || e.key === 'J') && state.analysis && ['workspace', 'findings'].includes(current)) { e.preventDefault(); step(1); }
  else if ((e.key === 'k' || e.key === 'K') && state.analysis && ['workspace', 'findings'].includes(current)) { e.preventDefault(); step(-1); }
  else if (e.key === 'Escape' && state.finding) { state.finding = null; emit('finding'); }
});

/* ---------- drag & drop ---------- */
function setDragging(on) { document.body.classList.toggle('dragging', on); document.body.dataset.dropLabel = t('drop.overlay'); }
async function setupDrop() {
  const native = await onNativeDrop((ev) => {
    if (ev.type === 'enter') setDragging(true);
    else if (ev.type === 'leave') setDragging(false);
    else { setDragging(false); if (state.job) return; analyzePaths(ev.paths, go); }
  }).catch(() => false);
  if (native) return;
  let depth = 0;
  window.addEventListener('dragenter', (e) => { e.preventDefault(); depth++; setDragging(true); });
  window.addEventListener('dragleave', () => { depth = Math.max(0, depth - 1); if (!depth) setDragging(false); });
  window.addEventListener('dragover', (e) => e.preventDefault());
  window.addEventListener('drop', (e) => {
    e.preventDefault(); depth = 0; setDragging(false);
    if (state.job) return;
    if (e.dataTransfer.files.length) analyzeBrowserFiles(e.dataTransfer.files, go);
    else { const txt = e.dataTransfer.getData('text/plain'); if (txt) analyze(call('v1.analyze_text', { name: 'dropped.txt', text: txt }), go); }
  });
}

/* ---------- boot ---------- */
async function boot() {
  try {
    await call('v1.ping');
    await loadSettings();
  } catch (e) {
    mount(viewEl, h('div', { class: 'page' }, h('div', { class: 'callout bad' }, h('b', {}, 'LogMind engine unavailable'), h('div', {}, e.message))));
    return;
  }
  call('v1.system_info').then((s) => { version = `v${s.app_version}`; renderRail(); }).catch(() => {});
  setLang(state.settings.language);
  applyTheme(state.settings.theme);
  window.matchMedia('(prefers-color-scheme: light)').addEventListener('change', () => { if (state.settings.theme === 'system') applyTheme('system'); });
  window.addEventListener('hashchange', route);
  window.addEventListener('error', (e) => toast(`${t('c.error')}: ${e.message}`, 'error'));
  window.addEventListener('unhandledrejection', (e) => toast(`${t('c.error')}: ${e.reason?.message || e.reason}`, 'error'));
  renderStatus();
  await setupDrop();
  route();
}
boot();
