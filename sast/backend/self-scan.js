// SecureShip self-scan: runs the SAST scanner over every tracked source file
// that .secureshipignore doesn't exclude. Exits 1 if any HIGH finding remains.
// Usage (from the repo root): node sast/backend/self-scan.js
import { execFileSync } from 'child_process';
import { existsSync, readFileSync } from 'fs';
import { scanCode } from './scanner.js';
import { parseIgnore, isIgnored } from './findings.js';

const patterns = existsSync('.secureshipignore')
  ? parseIgnore(readFileSync('.secureshipignore', 'utf8').split('\n'))
  : [];
const files = execFileSync('git', ['ls-files', '*.js', '*.mjs', '*.cjs', '*.ts'], { encoding: 'utf8' })
  .split('\n').filter(f => f && existsSync(f) && !isIgnored(f, patterns));

let highs = 0;
for (const file of files) {
  const found = scanCode(readFileSync(file, 'utf8'), file);
  const n = (sev) => found.filter(v => v.severity === sev).length;
  highs += n('HIGH');
  console.log(`${file}: HIGH ${n('HIGH')} MEDIUM ${n('MEDIUM')} LOW ${n('LOW')}`);
  for (const v of found.filter(v => v.severity === 'HIGH')) console.log(`    line ${v.line}: ${v.id} ${v.description}`);
}
console.log(highs === 0 ? 'Self-scan passed: 0 HIGH' : `Self-scan failed: ${highs} HIGH`);
process.exit(highs === 0 ? 0 : 1);
