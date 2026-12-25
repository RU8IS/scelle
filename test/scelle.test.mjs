import test from 'node:test';
import assert from 'node:assert/strict';
import { gzipSync } from 'node:zlib';
import { readTar } from '../src/archive.mjs';
import { analyze } from '../src/analyze.mjs';

function tar(files) {
  const blocks = [];
  for (const [name, content] of Object.entries(files)) {
    const c = Buffer.from(content), h = Buffer.alloc(512);
    h.write('project-1.0/' + name, 0); h.write('0000644\0', 100); h.write(c.length.toString(8).padStart(11, '0') + '\0', 124);
    h.write('        ', 148); h.write('0', 156); h.write('ustar\x0000', 257, 'latin1');
    h.write(h.reduce((a, b) => a + b, 0).toString(8).padStart(6, '0') + '\0 ', 148);
    blocks.push(h, c, Buffer.alloc((512 - c.length % 512) % 512));
  }
  return Buffer.concat([...blocks, Buffer.alloc(1024)]);
}
const read = (f) => readTar(tar(f));
const TRAP = 'x=`grep -aErls "marker" $srcdir/`\ncat $x | eval $map | $tool -d\necho $y | $SHELL\n';
const source = read({ 'main.c': 'int main;' });

test('reads a compressed archive and drops the root folder', () => {
  assert.equal(readTar(gzipSync(tar({ 'a/b.txt': 'hello' }))).get('a/b.txt').toString(), 'hello');
});
test('rejects an invalid or truncated file', () => {
  assert.throws(() => readTar(Buffer.alloc(2000, 65)));
  assert.throws(() => readTar(tar({ a: 'x'.repeat(2000) }).subarray(0, 1000)));
});
test('reports nothing when the release matches its source', () => {
  assert.deepEqual(analyze({ release: source, source }).findings, []);
});
test('alerts on a malicious script missing from the source', () => {
  const { findings } = analyze({ release: read({ 'main.c': 'int main;', 'm4/x.m4': TRAP }), source });
  assert.equal(findings[0].path, 'm4/x.m4'); assert.equal(findings[0].level, 'alert');
});
test('a file name alone is not enough', () => {
  assert.deepEqual(analyze({ release: read({ 'm4/build-to-host.m4': 'AC_DEFUN([x],[y])\n' }), source }).findings, []);
});
test('ignores comments', () => {
  assert.deepEqual(analyze({ release: read({ 'm4/x.m4': 'dnl echo x | $SHELL\n' }), source }).findings, []);
});
test('reports a trap already present in the previous release', () => {
  const p = read({ 'm4/x.m4': TRAP });
  const r = analyze({ release: p, source, previous: p });
  assert.equal(r.findings.length, 0); assert.equal(r.inherited[0].path, 'm4/x.m4');
});
