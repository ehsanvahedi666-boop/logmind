// Application shell: router, navigation rail, status bar, keyboard shortcuts, drag & drop.
import { h, icon, mount, toast } from './dom.js';
import { t, setLang, num } from './i18n.js';
import { call, isDesktop, onNativeDrop } from './api.js';
import { state, subscribe, loadSettings, loadAnalysis, cancelJob, emit } from './store.js';
import { welcomeView, dashboardView, analyze, analyzePaths, analyzeBrowserFiles, openPasteDialog } from './views/dashboard.js';
import { workspaceView, step } from './views/workspace.js';
import { assistantView } from './views/ai.js';
import { findingsView, rcaView, historyView, reportsView, settingsView, aboutView, applyTheme } from './views/pages.js';

const ROUTES = [
  ['dashboard', 'home', dashboardView], ['workspace', 'workspace', workspaceView], ['findings', 'list', findingsView], ['rca', 'tree', rcaView],
  ['assistant', 'spark', assistantView], ['history', 'history', historyView], ['reports', 'report', reportsView],
];
const BOTTOM = [['settings', 'settings', settingsView], ['about', 'info', aboutView]];
const VIEWS = Object.fromEntries([...ROUTES, ...BOTTOM, ['welcome', null, welcomeView]].map(([k, , v]) => [k, v]));

const viewEl = document.getElementById('view');
const railEl = document.getElementById('rail');
const statusEl = document.getElementById('status');
let current = null; let currentEl = null;

export function go(hash) { if (location.hash === hash) route(); else location.hash = hash; }

function renderRail() {
  const btn = ([k, ic]) => {
    const needs = ['workspace', 'findings', 'rca', 'assistant', 'reports'].includes(k);
    const badge = k === 'workspace' && state.analysis ? state.analysis.summary.critical + state.analysis.summary.high : 0;
    return h('button', { 'aria-label': t(`nav.${k}`), 'data-tip': t(`nav.${k}`), 'aria-current': current === k ? 'page' : null, 'data-nav': k,
      onClick: () => go(`#/${k}`), class: needs && !state.analysis ? 'faint' : '' }, icon(ic), badge ? h('span', { class: 'badge' }, num(badge)) : null);
  };
  mount(railEl, icon('logo', 'brand'), ROUTES.map(btn), h('div', { class: 'spacer' }), BOTTOM.map(btn));
}

function renderStatus() {
  const j = state.job; const a = state.analysis; const ai = state.aiStatus;
  const stage = j ? `${t(`progress.${j.stage}`) || j.stage}${j.total ? ` · ${t('progress.files', { done: num(j.done), total: num(j.total) })}` : ''}` : t('st.ready');
  mount(statusEl,
    h('span', { class: 'row' }, h('span', { class: `dot ${j ? 'busy' : ''}` }), stage),
    j ? h('div', { class: `progress ${j.total ? '' : 'indeterminate'}`, style: { width: '160px' } }, h('i', { style: { width: `${j.total ? Math.round((100 * j.done) / j.total) : 30}%` } })) : null,
    j ? h('button', { class: 'btn btn-sm btn-ghost', onClick: cancelJob, 'data-testid': 'cancel-job' }, icon('stop'), t('c.cancel')) : null,
    a && !j ? h('span', { class: 'muted' }, `${a.title} · ${t('st.findings', { n: num(a.findings.length) })} · ${t('st.ms', { ms: num(a.duration_ms) })}`) : null,
    h('span', { class: 'grow' }),
    h('span', { class: 'row' }, icon(ai && ai.provider !== 'offline' ? (ai.remote ? 'globe' : 'cpu') : 'wifioff'), !ai || ai.provider === 'offline' ? t('st.offline') : ai.remote ? t('st.remote_ai') : t('st.local_ai')),
    h('span', { class: 'faint' }, isDesktop ? 'desktop' : 'dev-bridge'));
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
  renderRail();
  try { currentEl = VIEWS[name](go); }
  catch (e) { console.error(e); currentEl = h('div', { class: 'page' }, h('div', { class: 'callout bad' }, `${t('c.error')}: ${e.message}`)); }
  mount(viewEl, currentEl);
  document.title = `LogMind — ${t(`nav.${name}`) === `nav.${name}` ? 'Welcome' : t(`nav.${name}`)}`;
}

subscribe((topic) => {
  if (topic === 'job') { renderStatus(); return; }
  if (topic === 'analysis' || topic === 'lang' || topic === 'cleared' || topic === 'settings') {
    renderStatus();
    if (topic !== 'settings' || current === 'assistant') route();
    else renderRail();
    return;
  }
  if (currentEl && currentEl._onState) currentEl._onState(topic);
});

/* ---------- keyboard shortcuts ---------- */
document.addEventListener('keydown', (e) => {
  if (document.querySelector('.backdrop')) return;
  const inField = /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName);
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'o') { e.preventDefault(); go('#/dashboard'); setTimeout(() => document.querySelector('[data-testid="open-files"]')?.click(), 0); return; }
  if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === 'v') { e.preventDefault(); openPasteDialog(go); return; }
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
