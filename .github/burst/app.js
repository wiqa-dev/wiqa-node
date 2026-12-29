'use strict';
const mode = process.env.MODE;
if (mode === 'other') require('@aikidosec/firewall');
const cluster = require('node:cluster');
if (cluster.isPrimary) {
  for (let i = 0; i < 4; i++) cluster.fork();
} else {
  const express = require('express');
  const app = express();
  app.use(express.json());
  if (mode === 'wiqa') app.use(require(process.env.LIB).express({ mode: 'block', logger: { warn() {}, error() {}, info() {} } }));
  const db = require('mysql2/promise').createPool({ host: '127.0.0.1', user: 'shop', password: 'shop', database: 'shop', connectionLimit: 10 });
  app.get('/page', (_q, s) => s.send('ok'));
  app.post('/order', async (q, s) => {
    const out = [];
    for (let i = 0; i < 5; i++) out.push((await db.execute('SELECT * FROM p WHERE name = ? OR id = ?', [q.body.name, q.body.items[i % 2].id]))[0].length);
    s.json({ out });
  });
  app.post('/attack', async (q, s, next) => {
    try { s.json((await db.query(`SELECT * FROM p WHERE name = '${q.body.name}'`))[0].length); } catch (e) { next(e); }
  });
  app.listen(Number(process.env.PORT), '127.0.0.1');
}
