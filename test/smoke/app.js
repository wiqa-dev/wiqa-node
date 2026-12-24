'use strict';
// A small app on the installed package (not this folder): Express and mysql2 against a real server, in each mode.
//   sh test/smoke/run.sh ./wiqa-x.y.z.tgz     or     sh test/smoke/run.sh wiqa@x.y.z
const assert = require('node:assert/strict');
const express = require('express');
const mysql = require('mysql2');
const wiqa = require('wiqa');

const connect = { host: '127.0.0.1', user: 'root', password: 'wiqa', database: 'wiqa', allowPublicKeyRetrieval: true };

async function check(mode) {
  const db = mysql.createPool(connect);
  const app = express();
  if (mode !== 'off') app.use(wiqa.express({ mode }));
  const answer = (res, next) => (error, rows) => (error ? next(error) : res.json(rows));
  app.get('/callback', (req, res, next) => { db.query('SELECT ? AS name', [req.query.name], answer(res, next)); });
  app.get('/execute', (req, res, next) => { db.execute('SELECT ? AS name', [req.query.name], answer(res, next)); });
  app.get('/promise', async (req, res) => res.json((await db.promise().query('SELECT ? AS name', [req.query.name]))[0]));
  app.get('/stream', (req, res, next) => {
    const rows = [];
    db.query('SELECT ? AS name', [req.query.name]).on('error', next).on('result', (row) => rows.push(row)).on('end', () => res.json(rows));
  });
  app.get('/unsafe', (req, res, next) => { db.query(`SELECT 1 AS one WHERE 'a' = '${req.query.name}'`, answer(res, next)); });
  const server = await new Promise((resolve) => { const s = app.listen(0, () => resolve(s)); });
  const get = (path, name) => fetch(`http://127.0.0.1:${server.address().port}${path}?name=${encodeURIComponent(name)}`);
  // many at once: every request gets its own answer
  await Promise.all(Array.from({ length: 200 }, async (_, n) => {
    const response = await get(['/callback', '/execute', '/promise', '/stream'][n % 4], `user${n}`);
    if (response.status !== 200) throw new Error(`${mode} ${response.url}: ${response.status} ${await response.text()}`);
    assert.deepEqual(await response.json(), [{ name: `user${n}` }]);
  }));
  assert.equal((await get('/unsafe', "x' OR '1'='1")).status, mode === 'block' ? 403 : 200, `${mode}: injection`);
  server.close();
  db.end();
  console.log(`${mode}: ok`);
}

(async () => {
  console.log(`wiqa ${require('wiqa/package.json').version}`);
  for (const mode of ['off', 'monitor', 'block']) await check(mode);
  process.exit(0);
})().catch((error) => { console.error(error); process.exit(1); });
