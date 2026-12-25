// node examples/measure.mjs <folder> name-version:previous-version ...
// The folder holds <name-version>.rel (release) and <name-version>.src (source) archives.
import { open } from '../src/archive.mjs';
import { analyze } from '../src/analyze.mjs';
const [folder, ...cases] = process.argv.slice(2);
for (const c of cases) {
  const [v, p] = c.split(':');
  const project = v.slice(0, v.lastIndexOf('-'));
  const release = open(`${folder}/${v}.rel`), source = open(`${folder}/${v}.src`);
  for (const previous of p ? [undefined, open(`${folder}/${project}-${p}.rel`)] : [undefined]) {
    const { summary: s, findings, inherited } = analyze({ release, source, previous });
    const n = (x) => findings.filter((f) => f.level === x).length;
    console.log(`${v} ${previous ? 'after ' + p : 'without previous release'} | ${s.added} added, ${s.modified} modified, ${s.scripts} scripts examined | ${n('alert')} alert(s), ${n('review')} to review, ${n('low')} low${previous ? `, ${inherited.length} inherited` : ''}`);
    for (const f of findings) console.log(`    ${f.score} ${f.path} [${f.reasons.map((r) => r.rule + '@' + r.line).join(' ')}]`);
    for (const f of inherited) console.log(`    inherited: ${f.score} ${f.path}`);
  }
}
