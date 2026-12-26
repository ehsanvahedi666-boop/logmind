// End-to-end UI tests against the real engine through the development bridge.
// Usage: node tests/e2e/run.mjs   (builds nothing; expects target/release/logmind)
import { spawn } from 'node:child_process';
import { mkdtempSync, cpSync, readFileSync, writeFileSync, mkdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { chromium } = require('playwright');

const root = resolve(new URL('../..', import.meta.url).pathname);
const bin = join(root, 'target/release/logmind');
const work = mkdtempSync(join(tmpdir(), 'lm-e2e-'));
const data = join(work, 'data');
const proj = join(work, 'demo-project');
cpSync(join(root, 'testdata/demo-project'), proj, { recursive: true });
const incident = join(work, 'incident');
cpSync(join(root, 'testdata/incident'), incident, { recursive: true });
const shots = process.env.E2E_SHOTS || join(root, 'test-results/e2e');
mkdirSync(shots, { recursive: true });

const results = [];
async function test(name, fn) {
  const t0 = Date.now();
  try { await fn(); results.push({ name, status: 'PASS', ms: Date.now() - t0 }); console.log(`PASS  ${name}`); }
  catch (e) {
    results.push({ name, status: 'FAIL', ms: Date.now() - t0, error: String(e.stack || e) }); console.log(`FAIL  ${name}\n      ${String(e.message || e).split('\n').slice(0, 3).join(' | ')}`);
    // Recover: close any open dialog so later tests start from a clean state.
    for (let i = 0; i < 3 && typeof page !== 'undefined'; i++) { if (await page.locator('.backdrop').count()) await page.keyboard.press('Escape'); }
  }
}
function assert(c, m) { if (!c) throw new Error(m || 'assertion failed'); }

const server = spawn(bin, ['serve-dev', '--port', '0', '--data', data, '--ui', join(root, 'ui')], { stdio: ['ignore', 'pipe', 'inherit'] });
const url = await new Promise((res, rej) => {
  let buf = '';
  server.stdout.on('data', (d) => { buf += d; const m = /LOGMIND_DEV_URL=(\S+)/.exec(buf); if (m) res(m[1]); });
  server.on('exit', (c) => rej(new Error(`server exited ${c}`)));
  setTimeout(() => rej(new Error('server start timeout')), 15000);
});
const base = url.split('#')[0].replace('/index.html', '');

const browser = await chromium.launch();
const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, acceptDownloads: true });
const page = await ctx.newPage();
page.setDefaultTimeout(10000);
const consoleErrors = [];
page.on('console', (m) => { if (m.type() === 'error') consoleErrors.push(m.text()); });
page.on('pageerror', (e) => consoleErrors.push(String(e)));
const shot = (n) => page.screenshot({ path: join(shots, `${n}.png`) });

await test('bridge rejects requests without the session token', async () => {
  const r = await fetch(`${base}/api`, { method: 'POST', body: JSON.stringify({ method: 'v1.ping', params: {} }) });
  assert(r.status === 401, `expected 401, got ${r.status}`);
  const r2 = await fetch(`${base}/../../etc/passwd`);
  assert(r2.status === 404 || r2.status === 400, `traversal status ${r2.status}`);
});

await test('first run shows welcome; language switch to Persian sets RTL', async () => {
  await page.goto(url);
  await page.waitForSelector('[data-testid="start"]');
  await page.click('text=فارسی');
  assert(await page.getAttribute('html', 'dir') === 'rtl', 'dir should be rtl');
  await shot('01-welcome-fa');
  await page.click('text=English');
  assert(await page.getAttribute('html', 'dir') === 'ltr', 'dir should be ltr');
  await page.click('[data-testid="start"]');
  await page.waitForSelector('[data-testid="dropzone"]');
  await shot('02-dashboard');
});

await test('analyze a project folder by path → workspace with findings', async () => {
  await page.fill('input[placeholder*="path"]', proj);
  await page.click('[data-testid="analyze-path"]');
  await page.waitForSelector('[data-testid="workspace"]', { timeout: 20000 });
  await page.waitForSelector('[data-testid="findings"] tr.frow');
  const n = await page.locator('[data-testid="findings"] tr.frow').count();
  assert(n >= 8, `expected >= 8 findings rows, got ${n}`);
  await shot('03-workspace');
});

await test('selecting a finding shows inspector details and highlights the source line', async () => {
  await page.click('tr.frow:has-text("Undefined name")');
  await page.waitForSelector('.issue-head h2:has-text("Undefined name")');
  await page.waitForSelector('.cl.hl .mark');
  const txt = await page.textContent('.cl.hl');
  assert(txt.includes('rowz'), `highlighted line should contain rowz: ${txt}`);
  for (const tab of ['Evidence', 'Root cause', 'Fix', 'Overview']) await page.click(`.tabs button:has-text("${tab}")`);
  await shot('04-inspector');
});

await test('severity filter and search narrow the findings table', async () => {
  const before = await page.locator('tr.frow').count();
  await page.click('.sevf.low');
  const after = await page.locator('tr.frow').count();
  assert(after < before, `low filter should reduce rows (${before} → ${after})`);
  await page.click('.sevf.low');
  await page.fill('[data-testid="filter"]', 'trailing comma');
  await page.waitForTimeout(300);
  assert(await page.locator('tr.frow').count() === 1, 'search should leave 1 row');
  await page.fill('[data-testid="filter"]', '');
  await page.waitForTimeout(300);
});

await test('J/K keyboard navigation moves the selection', async () => {
  await page.click('.issue-head h2');
  const first = await page.textContent('.issue-head h2');
  await page.keyboard.press('j');
  const second = await page.textContent('.issue-head h2');
  assert(first !== second, 'J should select another finding');
  await page.keyboard.press('k');
  assert(await page.textContent('.issue-head h2') === first, 'K should go back');
});

await test('fix review → apply to disk → verified → undo restores the original', async () => {
  const file = join(proj, 'config/settings.json');
  const original = readFileSync(file, 'utf8');
  await page.click('tr.frow:has-text("Trailing comma")');
  await page.click('.tabs button:has-text("Fix")');
  await page.click('[data-testid="review-fix"]');
  await page.waitForSelector('[data-testid="diff"]');
  await page.waitForSelector('[data-testid="verification"]:has-text("PASS")');
  await shot('05-fix-review');
  await page.click('button[data-action="unified"], .dialog .seg button:has-text("Unified")');
  await page.click('.dialog button[data-action="apply"]');
  await page.click('.dialog button[data-action="true"]');
  await page.waitForSelector('.toast:has-text("verified")');
  const patched = readFileSync(file, 'utf8');
  assert(patched !== original && JSON.parse(patched).database.port === 5432, 'file should now be valid JSON');
  await page.click('tr.frow:has-text("Trailing comma")');
  await page.click('.tabs button:has-text("Fix")');
  await page.click('[data-testid="undo"]');
  await page.waitForSelector('.toast:has-text("restored")');
  assert(readFileSync(file, 'utf8') === original, 'undo should restore the exact original bytes');
});

await test('rejecting a fix leaves the file untouched', async () => {
  const file = join(proj, 'app/main.py');
  const original = readFileSync(file, 'utf8');
  await page.click('tr.frow:has-text("Comparison to None")');
  await page.click('.tabs button:has-text("Fix")');
  await page.click('[data-testid="review-fix"]');
  await page.waitForSelector('[data-testid="diff"]');
  await page.click('.dialog button[data-action="reject"]');
  await page.waitForSelector('.toast:has-text("Nothing was changed")');
  assert(readFileSync(file, 'utf8') === original, 'file must be unchanged');
});

await test('root cause page shows causal chains', async () => {
  await page.click('[data-nav="rca"]');
  await page.waitForSelector('[data-testid="chain"]');
  await shot('06-rca');
});

await test('command palette (Ctrl+K) navigates and finds findings', async () => {
  await page.keyboard.press('Control+k');
  await page.waitForSelector('[data-testid="cmdk-input"]');
  await page.fill('[data-testid="cmdk-input"]', 'Trailing');
  await page.waitForSelector('.palette-item:has-text("Trailing comma")');
  await shot('07-command-palette');
  await page.keyboard.press('Enter');
  await page.waitForSelector('.issue-head h2:has-text("Trailing comma")');
  await page.click('.tabs button:has-text("Overview")');
  assert(await page.locator('[data-testid="fix-steps"] li').count() >= 1, 'numbered fix steps are shown');
});

await test('reports: HTML preview renders and every format downloads', async () => {
  await page.click('[data-nav="reports"]');
  await page.waitForSelector('iframe');
  const fr = page.frameLocator('iframe');
  await fr.locator('text=Trailing comma').first().waitFor();
  await shot('08-report');
  for (const fmt of ['HTML', 'PDF', 'JSON', 'TXT']) {
    await page.click(`.seg button:has-text("${fmt}")`);
    const [dl] = await Promise.all([page.waitForEvent('download'), page.click('[data-testid="save-report"]')]);
    const p = join(work, dl.suggestedFilename());
    await dl.saveAs(p);
    const b = readFileSync(p);
    assert(b.length > 200, `${fmt} too small`);
    if (fmt === 'PDF') assert(b.subarray(0, 5).toString() === '%PDF-', 'pdf magic');
    if (fmt === 'JSON') JSON.parse(b.toString());
    assert(!b.toString('latin1').includes(proj), `${fmt} report must not contain absolute paths`);
  }
});

await test('paste dialog analyzes pasted text', async () => {
  await page.click('[data-nav="dashboard"]');
  await page.click('[data-testid="paste"]');
  await page.selectOption('.dialog select', 'json');
  await page.fill('.dialog textarea', '{"a": 1,}');
  await page.click('.dialog button[data-action="go"]');
  await page.waitForSelector('tr.frow:has-text("Trailing comma")', { timeout: 15000 });
  await page.click('tr.frow:has-text("Trailing comma")');
  await page.click('.tabs button:has-text("Fix")');
  await page.click('[data-testid="review-fix"]');
  await page.waitForSelector('.dialog .callout:has-text("pasted")');
  assert(await page.locator('.dialog button[data-action="apply"]').count() === 0, 'pasted input must not offer apply-to-disk');
  await page.keyboard.press('Escape');
});

await test('history lists analyses, deletes one, purge requires typed confirmation', async () => {
  await page.click('[data-nav="history"]');
  await page.waitForSelector('[data-testid="history"] tbody tr');
  const n = await page.locator('[data-testid="history"] tbody tr').count();
  assert(n === 2, `expected 2 history rows, got ${n}`);
  await page.locator('[data-testid="history"] tbody tr').first().locator('button').click();
  await page.click('.dialog button[data-action="true"]');
  await page.waitForFunction(() => document.querySelectorAll('[data-testid="history"] tbody tr').length === 1);
  await page.click('button:has-text("Purge all history")');
  await page.fill('.dialog input', 'nope');
  await page.click('.dialog button[data-action="true"]');
  assert(await page.locator('.dialog').count() === 1, 'wrong confirmation must keep dialog open');
  await page.keyboard.press('Escape');
  assert(await page.locator('[data-testid="history"] tbody tr').count() === 1, 'nothing purged');
});

await test('settings: theme and language persist; no AI or network settings exist', async () => {
  await page.click('[data-nav="settings"]');
  await page.click('.seg button:has-text("Light")');
  assert(await page.getAttribute('html', 'data-theme') === 'light');
  await page.waitForSelector('[data-testid="privacy-note"]');
  assert(await page.locator('[data-testid="provider"]').count() === 0, 'AI provider setting must be gone');
  await page.click('[data-testid="save-settings"]');
  await page.waitForSelector('.toast:has-text("Settings saved")');
  await page.reload();
  await page.waitForSelector('#rail button');
  assert(await page.getAttribute('html', 'data-theme') === 'light', 'theme should persist');
  await page.click('[data-nav="settings"]');
  await shot('09-settings-light');
  await page.click('.seg button:has-text("فارسی")');
  await page.click('[data-testid="save-settings"]');
  await page.waitForFunction(() => document.documentElement.dir === 'rtl');
  await page.click('[data-nav="workspace"]').catch(() => {});
  await shot('10-rtl');
  await page.click('[data-nav="settings"]');
  await page.click('.seg button:has-text("English")');
  await page.click('.seg button:has-text("Dark"), .seg button:has-text("تیره")');
  await page.click('[data-testid="save-settings"]');
  await page.waitForFunction(() => document.documentElement.dir === 'ltr');
});

await test('Windows Event Viewer export is parsed and explained', async () => {
  await page.click('[data-nav="dashboard"]');
  await page.click('[data-testid="paste"]');
  await page.selectOption('.dialog select', 'csv');
  await page.fill('.dialog input', 'System.csv');
  await page.fill('.dialog textarea', 'Level,Date and Time,Source,Event ID,Task Category\nCritical,11/30/2026 9:14:00 AM,Microsoft-Windows-Kernel-Power,41,(63),The system has rebooted without cleanly shutting down first.\nError,11/30/2026 9:10:00 AM,Disk,7,None,"The device, \\Device\\Harddisk0\\DR0, has a bad block."\n');
  await page.click('.dialog button[data-action="go"]');
  await page.waitForSelector('tr.frow:has-text("Bad block")', { timeout: 15000 });
  await page.click('tr.frow:has-text("Bad block")');
  await page.waitForSelector('[data-testid="fix-steps"] li');
  await shot('11-windows-event');
});

await test('cross-file incident: timeline and time-stamped link reasons on the root cause page', async () => {
  await page.click('[data-nav="dashboard"]');
  await page.fill('input[placeholder*="path"]', incident);
  await page.click('[data-testid="analyze-path"]');
  await page.waitForSelector('[data-testid="findings"] tr.frow:has-text("Error burst")', { timeout: 20000 });
  await page.click('[data-nav="rca"]');
  const tl = await page.textContent('[data-testid="chain-timeline"]');
  assert(tl.startsWith('Incident timeline: 2024-05-01 10:00:00'), tl);
  const reasons = await page.locator('[data-testid="chain"] .reason').allTextContents();
  assert(reasons.some((r) => r.includes('400 ms after') && r.includes('postgres.log')), reasons.join(' | '));
  await shot('12-incident-rca');
});

await test('about page shows diagnostics and support matrix', async () => {
  await page.click('[data-nav="about"]');
  await page.waitForSelector('[data-testid="matrix"] tbody tr');
  assert(await page.locator('[data-testid="matrix"] tbody tr').count() >= 10);
});

await test('no uncaught errors in the browser console', async () => {
  const relevant = consoleErrors.filter((e) => !/favicon/.test(e));
  assert(relevant.length === 0, relevant.join('\n'));
});

await browser.close();
server.kill();
rmSync(work, { recursive: true, force: true });
writeFileSync(join(shots, 'results.json'), JSON.stringify(results, null, 2));
const failed = results.filter((r) => r.status !== 'PASS').length;
console.log(`\n${results.length - failed}/${results.length} passed`);
process.exit(failed ? 1 : 0);
