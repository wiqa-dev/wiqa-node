'use strict';
// Found by a trial shop and blog: ordinary requests that were refused, and spellings that passed.
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { DatabaseSync } = require('node:sqlite');
const express = require('express');
const wiqa = require('..');

const quiet = { warn() {}, error() {}, info() {} };
const listen = (app) => new Promise((resolve) => { const server = app.listen(0, '127.0.0.1', () => resolve(server)); });

test('lists of checked numbers and columns, typed JSON and OData pass; what hides in them does not', async (t) => {
  const db = new DatabaseSync(':memory:');
  db.exec('CREATE TABLE p (id INTEGER, name TEXT, price REAL); INSERT INTO p VALUES (1, \'a\', 1), (2, \'b\', 2), (3, \'c\', 3)');
  const app = express();
  app.use(express.json());
  app.use(wiqa.express({ mode: 'block', logger: quiet }));
  app.get('/ids', (req, res) => res.json(db.prepare(`SELECT id FROM p WHERE id IN (${req.query.ids})`).all()));
  app.get('/sort', (req, res) => res.json(db.prepare(`SELECT id FROM p ORDER BY ${req.query.sort}`).all()));
  app.use((req, res) => res.json(req.body ?? null));
  const server = await listen(app);
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  const get = async (path) => (await fetch(base + path)).status;
  const post = async (body) => (await fetch(`${base}/any`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })).status;
  assert.deepEqual(await (await fetch(`${base}/ids?ids=1,3`)).json(), [{ id: 1 }, { id: 3 }]);
  assert.equal(await get('/sort?sort=price,name%20desc'), 200);
  assert.equal(await get(`/any?$top=10&$filter=${encodeURIComponent("name eq 'a'")}&$select=name`), 200);
  assert.equal(await post({ _id: { $oid: '65f000000000000000000001' }, at: { $date: '2026-01-01' }, price: { $numberDecimal: '1.5' } }), 200);
  assert.equal(await get('/ids?ids=1,id'), 403);
  assert.equal(await get('/ids?ids=1)%20OR%20(1=1'), 403);
  assert.equal(await get(`/sort?sort=${encodeURIComponent('id,(select 1)')}`), 403);
  assert.equal(await post({ password: { $ne: '' } }), 403);
  assert.equal(await post({ show: { $filter: { input: '$tokens', cond: true } } }), 403);
  assert.equal(await post({ url: 'javascript:\talert(1)' }), 403);
  for (const link of ['jav&#x09;ascript:x', 'java&Tab;script:x', 'java&NewLine;script:x', 'java\tscript:x', '\u0001javascript:x']) {
    assert.equal(await post({ text: `<a href="${link}">x</a>` }), 403, link);
  }
  assert.equal(await post({ text: 'JavaScript:\n- arrays\n- maps' }), 200);
});

test('a sentence that mentions a host does not stop the app from calling its own service there', async (t) => {
  let calls = 0;
  const inner = http.createServer((req, res) => { calls += 1; res.end('ok'); });
  await new Promise((resolve) => { inner.listen(0, '127.0.0.1', resolve); });
  const { port } = inner.address();
  const app = express();
  app.use(express.json());
  app.use(wiqa.express({ mode: 'block', logger: quiet }));
  app.post('/notify', async (req, res) => { await (await fetch(`http://127.0.0.1:${port}/`)).text(); res.send('sent'); });
  app.post('/open', async (req, res) => { await (await fetch(req.body.msg)).text(); res.send('seen'); });
  app.post('/host', async (req, res) => { await (await fetch(`http://${req.body.msg}`)).text(); res.send('seen'); });
  app.post('/preview', async (req, res) => { await (await fetch(/http\S+/.exec(req.body.msg)[0])).text(); res.send('seen'); });
  const server = await listen(app);
  t.after(() => { server.close(); inner.close(); inner.closeAllConnections(); });
  const post = async (path, msg) => (await fetch(`http://127.0.0.1:${server.address().port}${path}`, { method: 'POST',
    headers: { 'content-type': 'application/json' }, body: JSON.stringify({ msg }) })).status;
  assert.equal(await post('/notify', 'it fails at http://127.0.0.1:1/x on my machine'), 200);
  assert.equal(await post('/notify', 'it fails at http://127.0.0.1/x on my machine'), 200);
  assert.equal(calls, 2);
  assert.equal(await post('/preview', `look at http://127.0.0.1:${port}/ please`), 403);
  assert.equal(await post('/preview', `look at http://127.0.0.1:0${port}/ please`), 403);
  assert.equal(await post('/preview', `http://127.0.0.1:${port}/`), 403);
  // a URL parser drops tabs and line ends; an address without a scheme is completed by the app
  for (const cut of [`http://127.0.0.1:${String(port)[0]}\t${String(port).slice(1)}/`, `ht\ttp://127.0.0.1:${port}/`, `http://127.0\n.0.1:${port}/`]) {
    assert.equal(await post('/open', cut), 403, JSON.stringify(cut));
  }
  assert.equal(await post('/host', `127.0.0.1:${port}/a b`), 403);
  assert.equal(calls, 2);
});

test('ownership when the id stands outside the WITH or the subquery, by rowid, and in a list', async (t) => {
  const db = new DatabaseSync(':memory:');
  db.exec('CREATE TABLE orders (id INTEGER PRIMARY KEY, owner_id INTEGER, note TEXT); INSERT INTO orders VALUES (1, 1, \'a\'), (2, 2, \'b\'), (3, 2, \'c\')');
  wiqa.ownedBy('orders', 'owner_id', { sql: true });
  const shapes = ['WITH x AS (SELECT * FROM orders) SELECT note FROM x WHERE id = ?', 'SELECT note FROM (SELECT * FROM orders) t WHERE t.id = ?',
    'WITH x AS (SELECT id AS order_id, note FROM orders) SELECT note FROM x WHERE order_id = ?', 'SELECT note FROM orders WHERE rowid = ?'];
  const app = express();
  app.use(wiqa.express({ mode: 'block', logger: quiet }));
  app.use((req, res, next) => { wiqa.setUser(2); next(); });
  app.get('/orders/:shape/:id', (req, res) => res.json(db.prepare(shapes[req.params.shape]).all(Number(req.params.id))));
  app.get('/list', (req, res) => {
    const ids = req.query.ids.split(',').map(Number);
    res.json(db.prepare(`SELECT note FROM orders WHERE id IN (${ids.map(() => '?')})`).all(...ids));
  });
  const server = await listen(app);
  t.after(() => { server.close(); require('../lib/idor').clearRules(); });
  const get = async (path) => (await fetch(`http://127.0.0.1:${server.address().port}${path}`)).status;
  for (const [i, sql] of shapes.entries()) {
    assert.equal(await get(`/orders/${i}/1`), 403, sql);
    assert.equal(await get(`/orders/${i}/2`), 200, sql);
  }
  assert.equal(await get('/list?ids=2,3'), 200);
  assert.equal(await get('/list?ids=2,1'), 403);
});
