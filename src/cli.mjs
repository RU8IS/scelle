#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { createHash } from 'node:crypto';
import { open, readTar } from './archive.mjs';
import { analyze } from './analyze.mjs';

const FILES = {
  release: ['https://snapshot.debian.org/file/38758c6609783b9a258f57c159c061f8dd7d1f5f', 'cdafe1632f139c82937cc1ed824f7a60b7b0a0619dfbbd681dcac02b1ac28f5b'],
  previous: ['https://github.com/tukaani-project/xz/releases/download/v5.4.6/xz-5.4.6.tar.gz', 'aeba3e03bf8140ddedf62a0a367158340520f6b384f75ca6045ccc6c0d43fd5c'],
  source: ['https://codeload.github.com/tukaani-project/xz/tar.gz/refs/tags/v5.6.0', null], // rebuilt by GitHub: bytes are not guaranteed to be stable
};

const HELP = `Scellé: finds code that ships in a release but is missing from the public source.

Usage:
  scelle replay [--json]
      Replay the 2024 xz attack (downloads about 6 MB, executes nothing)
  scelle compare <release> --source <source archive> [--previous <previous release>] [--json]
      Compare a release with its source

Archives can be .tar.gz, .tar.xz or .tar.
Without a global install, replace "scelle" with "node src/cli.mjs".

Exit codes: 0 no alert, 1 at least one alert, 2 error.`;

// A malicious file name must not be able to control the terminal.
const clean = (s) => s.replace(/[\p{Cc}\p{Cf}]/gu, '?');

function print({ summary: s, findings, inherited }) {
  console.log(`${s.total} files in the release: ${s.identical} identical to the source, ${s.added} added, ${s.modified} modified.`);
  console.log(`${s.scripts} new or changed build scripts were examined.\n`);
  if (!findings.length) console.log('No unusual behavior in the new lines.');
  for (const f of findings) {
    console.log(`[${f.level.toUpperCase()} ${f.score}/100] ${clean(f.path)}`);
    if (f.unknown) console.log('  - never seen before, neither in the source nor in a previous release provided');
    for (const r of f.reasons) console.log(`  - line ${r.line}: ${r.reason}\n      ${clean(r.excerpt)}`);
  }
  for (const f of inherited) console.log(`[ALREADY PRESENT ${f.score}/100] ${clean(f.path)}\n  - suspicious, but already in the previous release: check that one too`);
}

async function download([url, sum]) {
  const r = await fetch(url, { signal: AbortSignal.timeout(120_000) });
  if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
  const b = Buffer.from(await r.arrayBuffer());
  if (sum && createHash('sha256').update(b).digest('hex') !== sum) throw new Error(`${url}: the downloaded file is not the expected one`);
  return readTar(b);
}

function load(path) {
  try { return open(path); } catch (e) { throw new Error(e.code === 'ENOENT' ? `file not found: ${path}` : `${path}: ${e.message}`); }
}

try {
  const { values: o, positionals: [command, archive] } = parseArgs({ allowPositionals: true, options: { source: { type: 'string' }, previous: { type: 'string' }, json: { type: 'boolean' }, help: { type: 'boolean', short: 'h' } } });
  if (o.help || !command) { console.log(HELP); process.exit(o.help ? 0 : 2); }
  let result;
  if (command === 'replay') {
    console.error('xz 5.6.0 (compromised), compared with its source and with version 5.4.6. Downloading...\n');
    const [release, previous, source] = await Promise.all([FILES.release, FILES.previous, FILES.source].map(download));
    result = analyze({ release, previous, source });
  } else if (command === 'compare') {
    if (!archive) throw new Error('missing release archive. Run "scelle --help" for usage.');
    if (!o.source) throw new Error('missing --source <source archive>. Run "scelle --help" for usage.');
    result = analyze({ release: load(archive), source: load(o.source), previous: o.previous && load(o.previous) });
  } else throw new Error(`unknown command: ${command}. Run "scelle --help" for usage.`);
  o.json ? console.log(JSON.stringify(result, null, 2)) : print(result);
  process.exitCode = result.findings.some((f) => f.level === 'alert') || result.inherited.length ? 1 : 0;
} catch (e) { console.error(`Error: ${e.message}`); process.exitCode = 2; }
