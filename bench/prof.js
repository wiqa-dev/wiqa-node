'use strict';
// node bench/prof.js [folder]: where the server spends its time with wiqa on (self time by function).
const { fork } = require('node:child_process'); const fs = require('node:fs'); const os = require('node:os'); const path = require('node:path');
const { fire, once } = require('./layers');
(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wiqa-prof-'));
  const child = fork(path.join(__dirname, 'layers.js'), ['--serve', path.resolve(process.argv[2] || path.join(__dirname, '..')), 'all'], { execArgv: ['--cpu-prof', '--cpu-prof-interval=200', `--cpu-prof-dir=${dir}`] });
  const port = await once(child, 'port');
  await fire(port, 60000);
  child.send('exit'); await new Promise((r) => child.on('exit', r));
  const p = JSON.parse(fs.readFileSync(path.join(dir, fs.readdirSync(dir)[0])));
  const self = new Map(); let total = 0;
  p.samples.forEach((id, i) => self.set(id, (self.get(id) || 0) + p.timeDeltas[i]));
  const by = new Map(); let ours = 0;
  for (const n of p.nodes) { const t = self.get(n.id) || 0; total += t; const f = n.callFrame; const file = f.url.split(/[\\/]/).slice(-2).join('/'); const mine = /[\\/]lib[\\/](?!.*node_modules)/.test(f.url) && !/node_modules/.test(f.url) && !f.url.startsWith('node:'); if (mine) ours += t; const k = `${mine ? '* ' : '  '}${f.functionName || '(anon)'} ${file}:${f.lineNumber + 1}`; by.set(k, (by.get(k) || 0) + t); }
  console.log('total', total / 60000 | 0, 'us/request; wiqa own functions', (ours / 60000).toFixed(1));
  [...by].sort((a, b) => b[1] - a[1]).slice(0, 45).forEach(([k, t]) => console.log((t / 60000).toFixed(2).padStart(7), k));
})();
