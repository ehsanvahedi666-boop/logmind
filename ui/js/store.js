// Application state with a minimal publish/subscribe mechanism.
import { call } from './api.js';

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const CONF_RANK = { verified: 3, high: 2, medium: 1, low: 0 };

export const state = {
  settings: null,
  aiStatus: null,
  analysis: null,
  file: null,
  finding: null,
  sources: new Map(),
  fixes: [],
  job: null,
  filters: { sev: new Set(SEVERITIES), q: '', role: '', category: '', file: '' },
  sort: { key: 'severity', dir: 'desc' },
  inspectorTab: 'details',
  chat: [],
};

const subs = new Set();
export function subscribe(fn) { subs.add(fn); return () => subs.delete(fn); }
export function emit(topic) { for (const fn of subs) { try { fn(topic); } catch (e) { console.error(e); } } }

export function sevRank(s) { return SEV_RANK[s] ?? 0; }

export function filteredFindings() {
  const a = state.analysis; if (!a) return [];
  const f = state.filters; const q = f.q.trim().toLowerCase();
  const out = a.findings.filter((x) => f.sev.has(x.severity)
    && (!f.role || x.role === f.role)
    && (!f.category || x.category === f.category)
    && (!f.file || x.file === f.file)
    && (!q || `${x.title} ${x.file} ${x.rule_id} ${x.id} ${x.explanation}`.toLowerCase().includes(q)));
  const dir = state.sort.dir === 'asc' ? 1 : -1;
  const cmp = {
    severity: (a1, b1) => (SEV_RANK[a1.severity] - SEV_RANK[b1.severity]) || ((b1.role === 'root_cause') - (a1.role === 'root_cause')) * -1,
    location: (a1, b1) => a1.file.localeCompare(b1.file) || a1.line - b1.line,
    confidence: (a1, b1) => CONF_RANK[a1.confidence] - CONF_RANK[b1.confidence],
    title: (a1, b1) => a1.title.localeCompare(b1.title),
    role: (a1, b1) => a1.role.localeCompare(b1.role),
  }[state.sort.key] || (() => 0);
  return out.sort((a1, b1) => dir * cmp(a1, b1) || a1.file.localeCompare(b1.file) || a1.line - b1.line);
}

export function countsBySeverity(list) {
  const c = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of list) c[f.severity]++;
  return c;
}

export async function loadAnalysis(id) {
  const a = await call('v1.get_analysis', { id });
  state.analysis = a;
  state.sources.clear();
  state.finding = null;
  state.filters.file = '';
  state.chat = [];
  const firstWithFindings = a.findings.find((f) => f.severity !== 'info');
  state.file = firstWithFindings ? firstWithFindings.file : (a.files[0]?.path || null);
  state.fixes = await call('v1.fixes_list', { id }).catch(() => []);
  emit('analysis');
  return a;
}

export async function refreshAnalysis() {
  if (!state.analysis) return;
  const keepFinding = state.finding?.id;
  const a = await call('v1.get_analysis', { id: state.analysis.id });
  state.analysis = a;
  state.finding = a.findings.find((f) => f.id === keepFinding) || null;
  state.fixes = await call('v1.fixes_list', { id: a.id }).catch(() => []);
  emit('analysis');
}

export async function getSource(file, { force = false } = {}) {
  if (!state.analysis) return null;
  if (!force && state.sources.has(file)) return state.sources.get(file);
  const s = await call('v1.read_source', { analysis_id: state.analysis.id, file });
  state.sources.set(file, s);
  return s;
}

export function selectFinding(f, { jump = true } = {}) {
  state.finding = f;
  if (f && jump) {
    const isSourceFile = state.analysis.files.some((x) => x.path === f.file);
    if (isSourceFile) state.file = f.file;
  }
  emit('finding');
}

export function selectFile(path) { state.file = path; emit('file'); }

export async function loadSettings() {
  state.settings = await call('v1.settings_get');
  state.aiStatus = await call('v1.ai_status').catch(() => null);
  emit('settings');
}

/** Start an analysis job and poll it until completion. */
export async function runJob(startPromise) {
  const { job_id } = await startPromise;
  state.job = { id: job_id, stage: 'collecting', done: 0, total: 0 };
  emit('job');
  return new Promise((resolve, reject) => {
    const tick = async () => {
      try {
        const st = await call('v1.job_status', { job_id });
        state.job = { id: job_id, ...st };
        emit('job');
        if (st.finished) {
          state.job = null; emit('job');
          if (st.error) reject(new Error(st.error));
          else resolve(await loadAnalysis(st.analysis_id));
          return;
        }
        setTimeout(tick, 200);
      } catch (e) { state.job = null; emit('job'); reject(e); }
    };
    tick();
  });
}

export async function cancelJob() {
  if (state.job) await call('v1.job_cancel', { job_id: state.job.id }).catch(() => {});
}
