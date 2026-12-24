'use strict';
// Every check of wiqa's own is broken on purpose: in monitor mode the app must not notice, and nothing runs twice.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const childProcess = require('node:child_process');

const engine = require('../lib/engine');
let broken = false;
for (const [name, original] of Object.entries(engine)) {
  if (typeof original !== 'function' || /^class/.test(String(original))) continue;
  engine[name] = function breakable(...args) {
    if (broken) throw new Error('an internal fault');
    return original.apply(this, args);
  };
}
const wiqa = require('..');
const { patch } = require('../lib/guards/load');
const { collect, run } = require('../lib/context');
const express = require('express');
const { DatabaseSync } = require('node:sqlite');

process.removeAllListeners('warning');
const warnings = [];
process.on('warning', (w) => warnings.push(w));

const work = {
  sql: (q, s) => {
    const db = new DatabaseSync(':memory:');
    db.exec('create table t (a)');
    db.prepare('insert into t values (?)').run(q.body.a);
    s.json(db.prepare(`select a from t where a = '${q.body.a}'`).all());
  },
  file: (q, s) => s.json(fs.existsSync(`./${q.body.a}`)),
  read: (q, s) => fs.readFile(`./${q.body.a}`, (error) => s.json(error.code)),
  command: (q, s) => childProcess.exec(`echo ${q.body.a}`, (_e, out) => s.json(out.trim())),
  connect: (q, s) => http.get(`http://${q.body.a}:${s.socket.localPort}/ok`, (r) => { r.resume(); s.json(r.statusCode); }),
  redirect: (q, s) => s.redirect(`/${q.body.a}`),
};

async function answers(mode, breakAt) {
  const app = express();
  app.get('/ok', (_q, s) => s.end('ok'));
  app.use(express.json(), wiqa.express({ mode, logger: { warn() {}, error() {} } }));
  for (const [name, handler] of Object.entries(work)) app.post(`/${name}`, (q, s) => { if (breakAt === 'app') broken = true; handler(q, s); });
  app.use((error, _q, s, _n) => s.status(500).end(error.message));
  const server = app.listen(0);
  const out = {};
  for (const name of Object.keys(work)) {
    broken = breakAt === 'door';
    const response = await fetch(`http://127.0.0.1:${server.address().port}/${name}`, {
      method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/json' }, body: '{"a":"localhost"}',
    });
    out[name] = [response.status, await response.text()];
  }
  broken = false;
  server.closeAllConnections();
  server.close();
  return out;
}

test('monitor mode: a fault of wiqa does not change one answer of the app', async () => {
  const right = await answers('monitor', 'never');
  assert.deepEqual(right.sql, [200, '[{"a":"localhost"}]']);
  assert.equal(right.connect[0], 200);
  assert.deepEqual(await answers('monitor', 'door'), right);
  assert.deepEqual(await answers('monitor', 'app'), right);
  assert.ok(warnings.some((w) => w.code === 'WIQA_FAULT'));
});

test('block mode: a check that breaks stops the call', async () => {
  assert.equal((await answers('block', 'app')).sql[0], 500);
});

test('a hook that fails, before or after the call, runs it once and keeps its answer and its errors', () => {
  const inputs = collect({ body: { a: 'x' } });
  inputs.mode = 'monitor';
  for (const when of ['before', 'after']) {
    let calls = 0;
    const driver = { ask(x) { calls += 1; if (x === 'bad') throw new RangeError('the app\'s own'); return `answer ${x}`; } };
    patch(driver, 'ask', (original) => function hook(...args) {
      if (when === 'before') throw new Error('fault');
      original.apply(this, args);
      throw new Error('fault');
    });
    run(inputs, () => {
      assert.equal(driver.ask('q'), 'answer q');
      assert.equal(calls, 1);
      assert.throws(() => driver.ask('bad'), RangeError);
      assert.equal(calls, 2);
    });
  }
});
