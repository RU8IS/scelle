import { createHash } from 'node:crypto';
import { RULES, UNKNOWN_FILE, ALERT_THRESHOLD, REVIEW_THRESHOLD } from './rules.mjs';

const hash = (b) => createHash('sha256').update(b).digest('hex');
const isBinary = (b) => b.subarray(0, 8000).includes(0);
const linesOf = (b) => b.toString('utf8').split('\n').map((l) => l.trim());
const isComment = (l) => l === '' || /^(?:dnl\b|#(?!\{))/.test(l);

/** Files read by the build: this is where added code can run. */
export function isScript(path, content) {
  const name = path.split('/').pop();
  return /\.(?:m4|ac|am|sh|bash|mk|cmake)$/.test(name) || /^(?:configure|config\.\w+|GNUmakefile|[Mm]akefile)(?:\.\w+)?$/.test(name)
    || content.subarray(0, 2).toString('latin1') === '#!';
}

function index(archives) {
  const hashes = new Set(), knownLines = new Set();
  for (const a of archives) for (const [path, c] of a) {
    hashes.add(hash(c));
    if (!isBinary(c) && isScript(path, c)) for (const l of linesOf(c)) knownLines.add(l);
  }
  return { hashes, knownLines };
}

/**
 * Compares a release with its source and, if possible, with the previous release.
 * If the previous release was already compromised, the trap looks "known", so the
 * analysis is repeated without it. Alerts hidden that way are returned in `inherited`.
 */
export function analyze({ release, source, previous }) {
  const r = compare({ release, source, previous });
  const seen = new Set(r.findings.filter((f) => f.level === 'alert').map((f) => f.path));
  r.inherited = previous ? compare({ release, source }).findings.filter((f) => f.level === 'alert' && !seen.has(f.path)) : [];
  return r;
}

function compare({ release, source, previous }) {
  const { hashes, knownLines } = index(previous ? [source, previous] : [source]);
  const summary = { total: release.size, identical: 0, added: 0, modified: 0, scripts: 0 };
  const sourceHashes = new Set([...source.values()].map(hash));
  const findings = [];
  for (const [path, content] of release) {
    const h = hash(content);
    if (sourceHashes.has(h)) { summary.identical++; continue; }
    const added = !source.has(path);
    added ? summary.added++ : summary.modified++;
    if (hashes.has(h) || isBinary(content) || !isScript(path, content)) continue;
    summary.scripts++;
    const reasons = new Map();
    linesOf(content).forEach((l, i) => {
      if (isComment(l) || knownLines.has(l)) return;
      for (const r of RULES) if (!reasons.has(r.id) && r.pattern.test(l)) reasons.set(r.id, { rule: r.id, points: r.points, reason: r.reason, line: i + 1, excerpt: l.slice(0, 160) });
    });
    if (!reasons.size) continue;
    let score = [...reasons.values()].reduce((s, r) => s + r.points, 0);
    const unknown = added && !previous?.has(path);
    if (unknown) score += UNKNOWN_FILE;
    score = Math.min(100, score);
    findings.push({ path, score, level: score >= ALERT_THRESHOLD ? 'alert' : score >= REVIEW_THRESHOLD ? 'review' : 'low', unknown, reasons: [...reasons.values()] });
  }
  findings.sort((a, b) => b.score - a.score || a.path.localeCompare(b.path));
  return { summary, findings };
}
