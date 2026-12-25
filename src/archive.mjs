// Reads a tar archive (.gz, .xz or plain) in memory. Nothing is written to disk or executed.
import { readFileSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { spawnSync } from 'node:child_process';

const MAX_SIZE = 1024 ** 3;

function decompress(b) {
  if (b[0] === 0x1f && b[1] === 0x8b) return gunzipSync(b, { maxOutputLength: MAX_SIZE });
  if (b.subarray(0, 6).equals(Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0]))) {
    const r = spawnSync('xz', ['-dc'], { input: b, maxBuffer: MAX_SIZE });
    if (r.error || r.status !== 0) throw new Error(`cannot decompress xz data: ${r.error?.message ?? r.stderr}`);
    return r.stdout;
  }
  return b;
}

const text = (b) => { const f = b.indexOf(0); return b.toString('utf8', 0, f < 0 ? b.length : f); };

function paxPath(b) {
  for (let i = 0; i < b.length;) {
    const space = b.indexOf(32, i);
    const size = parseInt(b.toString('latin1', i, space), 10);
    if (!(size > 0)) return null;
    const line = b.toString('utf8', space + 1, i + size - 1);
    if (line.startsWith('path=')) return line.slice(5);
    i += size;
  }
  return null;
}

// Header checksum: also works for the old v7 tar format, which has no "ustar" marker.
function validChecksum(h) {
  let s = 0;
  for (let i = 0; i < 512; i++) s += i >= 148 && i < 156 ? 32 : h[i];
  return s === parseInt(text(h.subarray(148, 156)).trim(), 8);
}

/** Returns Map(path without the root folder -> content). */
export function readTar(raw) {
  const b = decompress(raw);
  if (b.length < 512 || !validChecksum(b.subarray(0, 512))) throw new Error("this file is not a recognized tar archive");
  const files = new Map();
  let nextName = null;
  for (let i = 0; i + 512 <= b.length && b[i] !== 0;) {
    const h = b.subarray(i, i + 512);
    const size = parseInt(text(h.subarray(124, 136)).trim() || '0', 8);
    if (!Number.isSafeInteger(size) || size < 0 || i + 512 + size > b.length) throw new Error('truncated or invalid tar archive');
    const type = String.fromCharCode(h[156] || 48);
    const body = b.subarray(i + 512, i + 512 + size);
    if (type === 'x') nextName = paxPath(body) ?? nextName;
    else if (type === 'L') nextName = text(body);
    else if (type !== 'g') {
      const prefix = h.toString('latin1', 257, 263) === 'ustar\0' ? text(h.subarray(345, 500)) : '';
      const name = (nextName ?? (prefix ? prefix + '/' : '') + text(h.subarray(0, 100))).replace(/^\.\//, '');
      nextName = null;
      const path = name.split('/').slice(1).join('/');
      if (type === '0' && path) files.set(path, body);
    }
    i += 512 + Math.ceil(size / 512) * 512;
  }
  return files;
}

export const open = (path) => readTar(readFileSync(path));
