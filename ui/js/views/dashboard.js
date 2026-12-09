// Welcome (first run) and dashboard: every input method lives here.
import { h, icon, toast, dialog, fmtBytes } from '../dom.js';
import { t, num, fmtDate, setLang } from '../i18n.js';
import { call, isDesktop, pickPaths } from '../api.js';
import { state, runJob, emit } from '../store.js';
import { emptyState, sevBadge, errorBox, statStrip } from './common.js';

const PASTE_TYPES = ['auto', 'log', 'python', 'javascript', 'typescript', 'java', 'csharp', 'cpp', 'c', 'go', 'rust', 'php', 'sql', 'sh', 'ps1', 'html', 'css', 'json', 'yaml', 'toml', 'xml', 'ini', 'csv', 'env', 'markdown', 'text'];
const PASTE_EXT = { log: 'log', python: 'py', javascript: 'js', typescript: 'ts', java: 'java', csharp: 'cs', cpp: 'cpp', c: 'c', go: 'go', rust: 'rs', php: 'php', sql: 'sql', sh: 'sh', ps1: 'ps1', html: 'html', css: 'css', json: 'json', yaml: 'yaml', toml: 'toml', xml: 'xml', ini: 'ini', csv: 'csv', env: 'env', markdown: 'md', text: 'txt' };
const MAX_BROWSER_FILE = 64 * 1024 * 1024;

/** Start an analysis and navigate to the workspace when it finishes. */
export async function analyze(startPromise, go) {
  try {
    await runJob(startPromise);
    go('#/workspace');
  } catch (e) {
    if (String(e.message).includes('cancel')) toast(t('c.cancel'), 'info');
    else toast(`${t('c.error')}: ${e.message}`, 'error', 7000);
  }
}

export function analyzePaths(paths, go) {
  if (!paths || !paths.length) return;
  return analyze(call('v1.analyze_paths', { paths }), go);
}

/** Browser-only path: files dropped/selected through HTML5 (no file system paths available). */
export async function analyzeBrowserFiles(files, go) {
  const list = [...files];
  if (!list.length) return;
  if (list.length > 1) toast(`${list.length} files selected — the development build analyzes the first one; use a folder path to analyze a project.`, 'info', 6000);
  const f = list[0];
  if (f.size > MAX_BROWSER_FILE) { toast(`${f.name}: ${fmtBytes(f.size)} exceeds the 64 MB limit.`, 'error'); return; }
  const text = await f.text();
  return analyze(call('v1.analyze_text', { name: f.name, text }), go);
}

export function openPasteDialog(go) {
  const name = h('input', { class: 'input', value: 'pasted.txt', 'aria-label': t('paste.name') });
  const type = h('select', { class: 'input select', 'aria-label': t('paste.type') }, PASTE_TYPES.map((v) => h('option', { value: v }, v === 'auto' ? t('paste.auto') : v)));
  const ta = h('textarea', { class: 'input ltr', rows: '16', placeholder: t('paste.placeholder'), autofocus: true, spellcheck: 'false', 'aria-label': t('paste.placeholder') });
  type.addEventListener('change', () => {
    const ext = PASTE_EXT[type.value];
    if (ext) name.value = name.value.replace(/\.[^.]*$/, '') + '.' + ext;
  });
  return dialog({
    title: t('paste.title'), wide: true,
    body: h('div', { class: 'col' }, h('div', { class: 'row' }, h('div', { class: 'field grow' }, h('label', {}, t('paste.name')), name), h('div', { class: 'field' }, h('label', {}, t('paste.type')), type)), ta),
    actions: [
      { label: t('c.cancel'), value: null },
      { label: t('c.analyze'), value: 'go', class: 'btn-primary', run: () => {
        if (!ta.value.trim()) { ta.focus(); return false; }
        const kind = type.value === 'auto' ? undefined : type.value;
        analyze(call('v1.analyze_text', { name: name.value.trim() || 'pasted.txt', text: ta.value, ...(kind ? { kind } : {}) }), go);
        return true;
      } },
    ],
  });
}

export function welcomeView(go) {
  const s = state.settings;
  const finish = async () => {
    s.first_run_done = true;
    try { await call('v1.settings_set', s); } catch (e) { toast(e.message, 'error'); }
    go('#/dashboard');
  };
  const langSel = h('div', { class: 'seg', role: 'group', 'aria-label': t('welcome.lang') },
    [['en', 'English'], ['fa', 'فارسی']].map(([v, l]) => h('button', { 'aria-pressed': String(s.language === v), onClick: () => { s.language = v; setLang(v); emit('lang'); } }, l)));
  const themeSel = h('div', { class: 'seg', role: 'group', 'aria-label': t('welcome.theme') },
    [['dark', t('set.dark')], ['light', t('set.light')]].map(([v, l]) => h('button', { 'aria-pressed': String(s.theme === v), onClick: () => { s.theme = v; document.documentElement.dataset.theme = v; emit('lang'); } }, l)));
  return h('div', { class: 'welcome' }, h('div', { class: 'welcome-inner' },
    icon('logo', 'hero-mark'),
    h('h1', {}, t('welcome.title')), h('p', { class: 'lead' }, t('welcome.lead')),
    h('div', { class: 'pillars' }, [['check', 'p1'], ['tree', 'p2'], ['shield', 'p3']].map(([ic, k]) => h('div', { class: 'pillar' }, icon(ic), h('b', {}, t(`welcome.${k}t`)), h('p', {}, t(`welcome.${k}d`))))),
    h('div', { class: 'row wrap', style: { gap: '24px', marginBottom: '24px' } },
      h('div', { class: 'col' }, h('span', { class: 'eyebrow' }, t('welcome.lang')), langSel),
      h('div', { class: 'col' }, h('span', { class: 'eyebrow' }, t('welcome.theme')), themeSel)),
    h('button', { class: 'btn btn-primary btn-lg', onClick: finish, 'data-testid': 'start' }, t('welcome.start'), icon('arrow', 'flip'))));
}

let browserInput = null;
/** Open files: native picker in the desktop app, an HTML file input in the development bridge. */
export async function openFiles(go) {
  if (isDesktop) { analyzePaths(await pickPaths({ multiple: true }), go); return; }
  if (!browserInput) {
    browserInput = h('input', { type: 'file', multiple: true, class: 'hidden', onChange: (e) => { analyzeBrowserFiles(e.target.files, go); e.target.value = ''; } });
    document.body.append(browserInput);
  }
  browserInput.click();
}

const CAPS = [['code', 'code'], ['config', 'braces'], ['logs', 'terminal'], ['win', 'windows'], ['scripts', 'layers'], ['text', 'type']];

export function dashboardView(go) {
  const openFolder = async () => { if (isDesktop) analyzePaths(await pickPaths({ directory: true, multiple: false }), go); };
  const pathIn = h('input', { class: 'input grow ltr', placeholder: t('path.placeholder'), 'aria-label': t('path.placeholder'), onKeydown: (e) => { if (e.key === 'Enter') submitPath(); } });
  const submitPath = () => { const v = pathIn.value.trim(); if (v) analyzePaths(v.split('\n').map((x) => x.trim()).filter(Boolean), go); };

  const drop = h('div', { class: 'drop', 'data-testid': 'dropzone' },
    h('div', { class: 'drop-icon' }, icon('upload')), h('h3', {}, t('drop.title')), h('p', { class: 'muted small', style: { margin: '0 auto 18px', maxWidth: '46ch' } }, t('drop.sub')),
    h('div', { class: 'row wrap', style: { justifyContent: 'center' } },
      h('button', { class: 'btn btn-primary', onClick: () => openFiles(go), 'data-testid': 'open-files' }, icon('file'), t('c.open_files')),
      h('button', { class: 'btn', onClick: openFolder, disabled: !isDesktop, title: isDesktop ? '' : t('c.desktop_only') }, icon('folder'), t('c.open_folder')),
      h('button', { class: 'btn', onClick: () => openPasteDialog(go), 'data-testid': 'paste' }, icon('paste'), t('c.paste'))),
    h('div', { class: 'path-row' }, pathIn, h('button', { class: 'btn', onClick: submitPath, 'data-testid': 'analyze-path' }, t('path.analyze'))));

  const a = state.analysis;
  const last = a ? h('div', { class: 'card last' },
    h('div', { style: { minWidth: '0', maxWidth: '34%' } }, h('div', { class: 'eyebrow' }, t('dash.last')), h('div', { class: 'ltr', style: { fontWeight: '600', marginTop: '4px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' } }, a.title), h('div', { class: 'xs faint' }, `${num(a.files.length)} ${t('hist.col.files')} · ${num(a.findings.length)} ${t('hist.col.findings')}`)),
    statStrip(a.summary),
    h('button', { class: 'btn', onClick: () => go('#/workspace') }, t('dash.open_last'), icon('arrow', 'flip'))) : null;

  const recent = h('div', {}, h('div', { class: 'skel', style: { height: '120px' } }));
  call('v1.history_list', { limit: 8 }).then((rows) => {
    recent.replaceChildren(rows.length ? h('div', { class: 'table-card' }, h('table', { class: 'table' },
      h('thead', {}, h('tr', {}, h('th', {}, t('hist.col.title')), h('th', {}, t('hist.col.date')), h('th', {}, t('hist.col.files')), h('th', {}, t('hist.col.findings')), h('th', {}, t('hist.col.max')))),
      h('tbody', {}, rows.map((r) => h('tr', { class: 'click', tabindex: '0', onClick: () => go(`#/workspace/${r.id}`), onKeydown: (e) => { if (e.key === 'Enter') go(`#/workspace/${r.id}`); } },
        h('td', {}, h('div', { style: { fontWeight: '500' } }, r.title), h('div', { class: 'xs faint ltr' }, r.input_summary)), h('td', { class: 'muted' }, fmtDate(r.created_at)),
        h('td', {}, num(r.file_count)), h('td', {}, num(r.finding_count)), h('td', {}, r.max_severity ? sevBadge(r.max_severity) : '—'))))))
      : emptyState('history', t('recent.empty')));
  }).catch((e) => recent.replaceChildren(errorBox(e)));

  return h('div', { class: 'page' }, h('div', { class: 'page-narrow' },
    h('div', { class: 'hero' },
      h('div', {}, h('span', { class: 'eyebrow' }, t('nav.dashboard')), h('h1', {}, t('dash.hero_title')), h('p', {}, t('dash.hero_sub')),
        h('div', { class: 'pills' }, [['lock', 'welcome.p3t'], ['check', 'welcome.p1t'], ['tree', 'welcome.p2t']].map(([ic, k]) => h('span', { class: 'pill' }, icon(ic), t(k))))),
      drop),
    last,
    h('h2', {}, t('dash.caps')),
    h('div', { class: 'caps' }, CAPS.map(([k, ic]) => h('div', { class: 'cap' }, h('div', { class: 'ic' }, icon(ic)), h('b', {}, t(`cap.${k}.t`)), h('p', {}, t(`cap.${k}.d`))))),
    h('h2', {}, t('recent')), recent));
}
