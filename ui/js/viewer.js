// Virtualised source / log viewer with lightweight syntax highlighting and finding markers.
// Only the visible window of lines is in the DOM, so 100k+ line files stay responsive.
import { h, clear } from './dom.js';

const KW = {
  python: 'and as assert async await break class continue def del elif else except finally for from global if import in is lambda nonlocal not or pass raise return try while with yield match case None True False self',
  javascript: 'async await break case catch class const continue debugger default delete do else export extends finally for from function if import in instanceof let new of return super switch this throw try typeof var void while with yield null undefined true false',
  typescript: 'async await break case catch class const continue debugger default delete do else enum export extends finally for from function if implements import in instanceof interface let new of private protected public readonly return static super switch this throw try type typeof var void while yield null undefined true false any unknown never string number boolean',
  rust: 'as async await break const continue crate dyn else enum extern false fn for if impl in let loop match mod move mut pub ref return self Self static struct super trait true type unsafe use where while Some None Ok Err',
  go: 'break case chan const continue default defer else fallthrough for func go goto if import interface map package range return select struct switch type var nil true false',
  java: 'abstract assert boolean break byte case catch char class const continue default do double else enum extends final finally float for if implements import instanceof int interface long native new package private protected public return short static super switch synchronized this throw throws try void volatile while null true false var',
  c: 'auto break case char const continue default do double else enum extern float for goto if inline int long register return short signed sizeof static struct switch typedef union unsigned void volatile while NULL include define ifdef ifndef endif class namespace public private protected template typename virtual new delete nullptr bool true false using std',
  csharp: 'abstract as base bool break byte case catch char checked class const continue decimal default delegate do double else enum event explicit extern false finally fixed float for foreach goto if implicit in int interface internal is lock long namespace new null object operator out override params private protected public readonly ref return sbyte sealed short sizeof static string struct switch this throw true try typeof uint ulong unchecked unsafe ushort using var virtual void volatile while async await',
  php: 'abstract and array as break callable case catch class clone const continue declare default do echo else elseif empty enddeclare endfor endforeach endif endswitch endwhile extends final finally fn for foreach function global goto if implements include instanceof insteadof interface isset list match namespace new or print private protected public require require_once return static switch throw trait try unset use var while yield null true false',
  sql: 'select from where and or not insert into values update set delete create table drop alter index join left right inner outer on group by order having limit offset as distinct union all null is in like between case when then else end primary key foreign references grant revoke',
  bash: 'if then else elif fi for while do done case esac function in return local export echo exit set unset readonly shift source',
  powershell: 'begin break catch class continue data do dynamicparam else elseif end exit filter finally for foreach from function if in param process return switch throw trap try until using var while',
  css: '', html: '', json: 'true false null', yaml: 'true false null yes no', toml: 'true false',
};
const LANG_MAP = { Python: 'python', JavaScript: 'javascript', TypeScript: 'typescript', TSX: 'typescript', Rust: 'rust', Go: 'go', Java: 'java', C: 'c', 'C++': 'c', 'C#': 'csharp', PHP: 'php', SQL: 'sql', Bash: 'bash', PowerShell: 'powershell', CSS: 'css', HTML: 'html' };
const kwSets = Object.fromEntries(Object.entries(KW).map(([k, v]) => [k, new Set(v.split(' ').filter(Boolean))]));
const COMMENT = { python: '#', bash: '#', powershell: '#', yaml: '#', toml: '#', ini: ';', sql: '--' };

export function langKey(src) {
  if (!src) return 'text';
  if (src.language) return LANG_MAP[src.language] || 'text';
  return { json: 'json', yaml: 'yaml', toml: 'toml', ini: 'ini', env: 'bash', xml: 'html', log: 'log' }[src.kind] || 'text';
}

const TOKEN_RE = /("(?:[^"\\]|\\.)*"?|'(?:[^'\\]|\\.)*'?|`(?:[^`\\]|\\.)*`?)|(\b\d+(?:\.\d+)?\b|\b0x[0-9a-fA-F]+\b)|([A-Za-z_$][\w$]*)(\s*\()?|(\/\/.*$|#.*$|--.*$|;.*$|\/\*.*?\*\/)/g;

/** Return a DocumentFragment with highlighted tokens for one line. */
function highlight(line, lang) {
  const frag = document.createDocumentFragment();
  if (lang === 'text' || lang === 'log' || line.length > 2000) { frag.append(line); return frag; }
  const kws = kwSets[lang] || new Set();
  const cmt = COMMENT[lang] || '//';
  let last = 0; let m;
  TOKEN_RE.lastIndex = 0;
  while ((m = TOKEN_RE.exec(line))) {
    const [all, str, n, id, call, com] = m;
    let cls = null;
    if (com) {
      const ok = com.startsWith(cmt) || com.startsWith('/*') || (cmt === '//' && com.startsWith('//'));
      if (!ok) { continue; }
      cls = 'tk-c';
    } else if (str) cls = 'tk-s';
    else if (n) cls = 'tk-n';
    else if (id) cls = kws.has(lang === 'sql' ? id.toLowerCase() : id) ? 'tk-k' : call ? 'tk-f' : /^[A-Z][a-z]/.test(id) && lang !== 'sql' ? 'tk-t' : null;
    if (!cls) continue;
    const text = com ? line.slice(m.index) : (id ? id : all);
    if (m.index > last) frag.append(line.slice(last, m.index));
    frag.append(h('span', { class: cls }, text));
    last = m.index + text.length;
    if (com) { last = line.length; break; }
    TOKEN_RE.lastIndex = last;
  }
  if (last < line.length) frag.append(line.slice(last));
  return frag;
}

const LINE_H = 20;
const LEVEL_RE = /\b(FATAL|CRITICAL|ERROR|SEVERE|Traceback|Exception|panic)\b/;
const WARN_RE = /\b(WARN|WARNING)\b/;

/**
 * Create a viewer. opts: { text, lang, markers: Map(line -> {sev, findings}), onLineClick }
 * Returns { el, scrollToLine(line, colStart, colEnd), setErrorsOnly(bool) }
 */
export function createViewer(opts) {
  const lines = opts.text.split(/\r?\n/);
  if (lines.length > 1 && lines[lines.length - 1] === '') lines.pop();
  const isLog = opts.lang === 'log';
  let index = lines.map((_, i) => i);
  let hl = { line: 0, c1: 0, c2: 0, sev: 'info' };
  const spacer = h('div', { class: 'spacer' });
  const inner = h('div', { class: 'lines' });
  spacer.append(inner);
  const el = h('div', { class: 'viewer', tabindex: '0', role: 'region', 'aria-label': 'Source viewer' }, spacer);
  const gutterW = Math.max(4, String(lines.length).length) * 8 + 32;

  function render() {
    spacer.style.height = `${index.length * LINE_H + 40}px`;
    const top = el.scrollTop; const vh = el.clientHeight || 600;
    const first = Math.max(0, Math.floor(top / LINE_H) - 30);
    const last = Math.min(index.length, Math.ceil((top + vh) / LINE_H) + 30);
    inner.style.transform = `translateY(${first * LINE_H}px)`;
    clear(inner);
    for (let k = first; k < last; k++) {
      const i = index[k]; const no = i + 1; const text = lines[i];
      const mk = opts.markers?.get(no);
      const cls = ['cl'];
      if (hl.line === no) cls.push('hl');
      if (isLog) { if (LEVEL_RE.test(text)) cls.push('lvl-error'); else if (WARN_RE.test(text)) cls.push('lvl-warn'); }
      const ln = h('span', { class: `ln ${mk ? mk.sev : ''}`, style: { width: `${gutterW}px` } }, mk ? h('i', { class: 'mk', title: mk.titles.join('\n') }) : null, String(no));
      let tx;
      if (hl.line === no && hl.c2 > hl.c1) {
        const chars = [...text];
        const a = Math.max(0, hl.c1 - 1); const b = Math.min(chars.length, hl.c2 - 1);
        tx = h('span', { class: 'tx' }, highlight(chars.slice(0, a).join(''), opts.lang), h('span', { class: `mark ${hl.sev}` }, chars.slice(a, b).join('') || ' '), highlight(chars.slice(b).join(''), opts.lang));
      } else {
        tx = h('span', { class: 'tx' }, highlight(text, opts.lang));
      }
      inner.append(h('div', { class: cls.join(' '), 'data-line': no, onClick: () => opts.onLineClick?.(no) }, ln, tx));
    }
  }
  let raf = 0;
  el.addEventListener('scroll', () => { cancelAnimationFrame(raf); raf = requestAnimationFrame(render); });
  new ResizeObserver(() => render()).observe(el);

  return {
    el,
    lineCount: lines.length,
    scrollToLine(line, c1 = 0, c2 = 0, sev = 'info') {
      hl = { line, c1, c2: c2 || c1 + 1, sev };
      let k = index.indexOf(line - 1);
      if (k < 0) { index = lines.map((_, i) => i); k = line - 1; }
      const target = Math.max(0, k * LINE_H - (el.clientHeight || 600) / 3);
      el.scrollTop = target;
      render();
    },
    setErrorsOnly(on) {
      index = on ? lines.map((_, i) => i).filter((i) => LEVEL_RE.test(lines[i]) || WARN_RE.test(lines[i]) || opts.markers?.has(i + 1) || /^\s+(at |File ")/.test(lines[i])) : lines.map((_, i) => i);
      el.scrollTop = 0; render();
    },
    render,
  };
}
