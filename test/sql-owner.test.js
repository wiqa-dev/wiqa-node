'use strict';
// Ownership in SQL written by hand. The real drivers run against real servers in test/databases.test.js (CI).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { DatabaseSync } = require('node:sqlite');
const wiqa = require('..');
const { collect, run } = require('../lib/context');
const { runAfter, plan } = require('../lib/sql-owner');

wiqa.installGuards();

function database() {
  const db = new DatabaseSync(':memory:');
  db.exec("create table orders (id integer primary key, owner_id text, total int, public int default 0)");
  db.exec("insert into orders (id, owner_id, total) values (1, 'ali', 10), (2, 'sara', 20), (3, 'ali', 30)");
  return db;
}

/** What ali gets with these values in the request: the result, or the kind of finding that refused it. */
function asAli(body, work) {
  const inputs = collect({ body });
  inputs.mode = 'block';
  return run(inputs, () => {
    wiqa.setUser('ali');
    try { return work(); } catch (error) { if (error.finding) return error.finding.kind; throw error; }
  });
}

test.beforeEach(() => wiqa.ownedBy('orders', 'owner_id', { sql: true }));
test.afterEach(() => wiqa.clearOwnershipRules());

test("someone else's record is not read, changed or deleted", () => {
  const db = database();
  for (const [sql, ...params] of [
    ['select * from orders where id = ?', 2], ['select total from orders o where o.id = ? and total > ?', 2, 1],
    ['update orders set total = ? where id = ?', 0, 2], ['delete from orders where id in (?, ?)', 1, 2],
    ['update "orders" set total = 0 where ("orders"."id" = 2)'],
  ]) {
    for (const method of ['get', 'all', 'run']) {
      assert.equal(asAli({ ids: [1, 2] }, () => db.prepare(sql)[method](...params)), 'idor', `${method} ${sql}`);
    }
  }
  assert.equal(asAli({ id: 2 }, () => db.exec('delete from orders where id = 2')), 'idor');
  assert.equal(asAli({ id: 2 }, () => db.prepare('delete from orders where id = :id').run({ id: 2 })), 'idor');
  assert.equal(asAli({ order_id: 2, ownerId: 'sara' }, () => db.prepare('select * from orders where owner_id = ?').all('sara')), 'idor');
  assert.equal(db.prepare('select sum(total) n from orders').get().n, 60);
});

test('own records, scoped statements, lists and records the user did not name pass', () => {
  const db = database();
  assert.equal(asAli({ id: 1 }, () => db.prepare('select total from orders where id = ?').get(1)).total, 10);
  assert.equal(asAli({ id: 3 }, () => db.prepare('update orders set total = 31 where id = ?').run(3)).changes, 1);
  assert.equal(asAli({ id: 2 }, () => db.prepare('select * from orders where id = ? and owner_id = ?').get(2, 'ali')), undefined);
  assert.equal(asAli({ q: 'x' }, () => db.prepare('select * from orders where id = ?').get(2)).total, 20);
  assert.equal(asAli({ id: 2 }, () => db.prepare('select * from orders').all()).length, 3);
  assert.equal(asAli({ id: 9 }, () => db.prepare('select * from orders where id = ?').get(9)), undefined);
  wiqa.ownedBy('orders', 'owner_id', { sql: true, sharedIf: (o) => o.total === 20 });
  assert.equal(asAli({ id: 2 }, () => db.prepare('select id from orders where id = ?').get(2)).id, 2);
});

test('without {sql: true} a rule is about a collection, and statements are not touched', () => {
  wiqa.clearOwnershipRules();
  wiqa.ownedBy('orders', 'owner_id');
  assert.equal(asAli({ id: 2 }, () => database().prepare('select * from orders where id = ?').get(2)).total, 20);
});

test('a wrong column name is reported once and the app goes on', async () => {
  wiqa.ownedBy('orders', 'no_such_column', { sql: true });
  const warned = new Promise((resolve) => { process.once('warning', (w) => resolve(w.message)); });
  const db = database();
  assert.equal(asAli({ id: 2 }, () => db.prepare('select * from orders where id = ?').get(2)).total, 20);
  assert.match(await warned, /no_such_column/);
});

test('drivers that answer later: the statement waits for the owner, by callback and by promise', async () => {
  const sent = [];
  const driver = (text, values, callback) => {
    sent.push(text);
    const result = { rows: text.includes('wiqa owner') ? values.map((v) => ({ wiqa_owner: v === 2 ? 'sara' : 'ali' })) : ['done'] };
    if (callback) { setImmediate(callback, null, result); return undefined; }
    return Promise.resolve(result);
  };
  const ask = (id, callback) => {
    const inputs = collect({ body: { id } });
    inputs.mode = 'block';
    return run(inputs, () => {
      wiqa.setUser('ali');
      const args = ['delete from orders where id = $1', [id], ...(callback ? [callback] : [])];
      return runAfter(plan(inputs, args[0], args[1], 'postgresql'), {}, args, driver);
    });
  };
  await assert.rejects(ask(2), /idor/);
  assert.match(await new Promise((resolve) => { ask(2, resolve); }).then((e) => e.message), /idor/);
  assert.ok(sent.every((text) => text.startsWith('/* wiqa owner */ SELECT owner_id AS wiqa_owner FROM orders WHERE id IN ($1)')), sent[0]);
  assert.deepEqual((await ask(1)).rows, ['done']);
  assert.deepEqual((await new Promise((resolve) => { ask(1, (_e, result) => resolve(result)); })).rows, ['done']);
});

test('what a connection is sent behind a waiting statement keeps its order; pools do not wait', async () => {
  const order = async (pool, callbacks) => {
    const sent = [];
    const connection = {};
    const driver = (text, values, callback) => {
      if (!text.includes('wiqa owner')) sent.push(text);
      const result = { rows: text.includes('wiqa owner') ? values.map((v) => ({ wiqa_owner: v === 2 ? 'sara' : 'ali' })) : [] };
      if (callback) { setImmediate(callback, null, result); return undefined; }
      return new Promise((resolve) => { setImmediate(resolve, result); });
    };
    const inputs = collect({ body: { ids: [1, 2, 3] } });
    inputs.mode = 'block';
    await run(inputs, () => {
      wiqa.setUser('ali');
      const send = (sql, values = []) => {
        const go = (args) => runAfter(plan(inputs, sql, values, 'postgresql'), connection, args, driver, driver, pool);
        return callbacks ? new Promise((resolve) => { go([sql, values, resolve]); }) : go([sql, values]).catch(() => {});
      };
      return Promise.all([send('begin'), send('delete from orders where id = $1', [1]), send('select 1'),
        send('update orders set total = 0 where id = $1', [2]), send('delete from orders where id = $1', [3]), send('commit')]);
    });
    return sent.map((text) => text.split(' ')[0]);
  };
  const inOrder = ['begin', 'delete', 'select', 'delete', 'commit'];
  assert.deepEqual(await order(false, false), inOrder);
  assert.deepEqual(await order(false, true), inOrder);
  assert.deepEqual(await order(true, false), ['begin', 'select', 'commit', 'delete', 'delete']);
});

test('a queued driver throw reaches its callback and releases the connection', async () => {
  const connection = {};
  const inputs = collect({ body: { id: 2 } }); inputs.mode = 'block';
  const gate = {};
  const throwing = () => { throw new Error('driver stopped'); };
  await run(inputs, async () => {
    wiqa.setUser('ali');
    const firstArgs = ['delete from orders where id = $1', [2], () => {}];
    const ask = (_sql, _values, callback) => { gate.done = callback; };
    runAfter(plan(inputs, firstArgs[0], firstArgs[1], 'postgresql'), connection, firstArgs, () => {}, ask);
    const secondArgs = ['select 1', [], (error) => { gate.error = error; }];
    runAfter(null, connection, secondArgs, throwing);
    gate.done(null, { rows: [] });
    await new Promise((resolve) => setImmediate(resolve));
  });
  assert.match(gate.error.message, /driver stopped/);
  const { isWaiting } = require('../lib/sql-owner');
  assert.equal(isWaiting(connection), false);
});

test('when the owner cannot be read the statement does not run in block mode, and the rule stays on', async () => {
  const lost = new Error('Connection terminated unexpectedly');
  const work = (mode) => {
    const sent = [];
    const driver = async (text) => { if (text.includes('wiqa owner')) throw lost; sent.push(text); return { rows: [] }; };
    const inputs = collect({ body: { id: 2 } });
    inputs.mode = mode;
    return run(inputs, async () => {
      wiqa.setUser('ali');
      const args = ['update orders set total = 0 where id = $1', [2]];
      const outcome = await runAfter(plan(inputs, ...args, 'postgresql'), {}, args, driver).then(() => 'ran', (error) => error);
      return [outcome, sent.length];
    });
  };
  assert.deepEqual(await work('block'), [lost, 0]);
  assert.deepEqual(await work('monitor'), ['ran', 1]);
  assert.equal(asAli({ id: 2 }, () => database().prepare('select * from orders where id = ?').get(2)), 'idor');
});

test('a schema in the rule, and a victim hidden in a very long list', () => {
  wiqa.clearOwnershipRules();
  wiqa.ownedBy('public.orders', 'owner_id', { sql: true });
  const ids = [2, ...Array.from({ length: 70_000 }, (_, i) => 1000 + i)];
  const inputs = collect({ body: { ids } });
  inputs.mode = 'block';
  run(inputs, () => {
    wiqa.setUser('ali');
    const asked = plan(inputs, 'delete from orders where id = ANY($1)', [ids], 'postgresql');
    assert.equal(asked.values.length, 0);
    assert.throws(() => asked.judge(database().prepare(asked.text).all()), /idor/);
  });
});
