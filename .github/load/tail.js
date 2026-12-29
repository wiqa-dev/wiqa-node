'use strict';
const cluster = require('node:cluster');
if (cluster.isPrimary) { const kids = Array.from({ length: 4 }, () => cluster.fork()); process.on('SIGTERM', () => { for (const k of kids) k.process.kill('SIGKILL'); process.exit(0); }); } else {
  const express = require('express'), { DatabaseSync } = require('node:sqlite');
  const db = new DatabaseSync(process.env.DB), app = express(), busy = Number(process.env.BUSY);
  app.use(express.json());
  if (process.env.WIQA_DIR !== 'none') app.use(require(process.env.WIQA_DIR).express({ mode: 'block', logger: { warn() {}, error() {}, info() {} } }));
  app.get('/', (q, s) => s.send('ok'));
  app.post('/order', (q, s) => {
    const end = performance.now() + busy, out = [];
    for (let i = 0; i < 5; i++) out.push(db.prepare('SELECT * FROM p WHERE name = ? OR id = ?').all(q.body.name, q.body.items[i % 2].id).length);
    while (performance.now() < end);
    s.json({ out });
  });
  app.listen(Number(process.argv[2]), '127.0.0.1');
}
