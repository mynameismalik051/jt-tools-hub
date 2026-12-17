// Usage: node scripts/check.mjs  -> registry + har tool file ko verify karta hai (syntax + files exist)
import fs from 'node:fs'; import vm from 'node:vm';
const reg = JSON.parse(fs.readFileSync('registry.json', 'utf8'));
let bad = 0; const ids = new Set();
for (const t of reg.tools) {
  const errs = [];
  if (!t.id || ids.has(t.id)) errs.push('id missing/duplicate'); ids.add(t.id);
  if (!fs.existsSync(t.file)) errs.push('file nahi mili: ' + t.file);
  else if (t.type === 'script') { try { new vm.Script(fs.readFileSync(t.file, 'utf8'), { filename: t.file }); } catch (e) { errs.push('syntax error: ' + e.message); } }
  console.log((errs.length ? '❌' : '✅') + ' ' + t.id + (errs.length ? ' — ' + errs.join('; ') : ''));
  if (errs.length) bad++;
}
process.exit(bad ? 1 : 0);
