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

test("someone else's record named by OR, CAST or BETWEEN", () => {
  const db = database();
  const ask = (body, sql, ...params) => asAli(body, () => db.prepare(sql).all(...params));
  for (const [sql, ...params] of [
    ['select * from orders where id = ? or total = ?', 2, 999], ['select * from orders where total = ? or (id = ? and total > 1)', 999, 2],
    ['select * from orders where total > 0 and (id = ? or id = ?)', 1, 2], ['select * from orders where cast(id as text) = ?', '2'],
    ['select * from orders o where ? = cast(o.id as varchar(20))', '2'], ['select * from orders where id = cast(? as integer)', '2'],
    ['select * from orders where id between ? and ?', 2, 2], ['select * from orders where id between ? and ?', 1, 2],
    ['select * from orders where id in (cast(? as integer), 9)', 2], ['select * from orders where id = cast(? as integer)', '2abc'],
    [`select * from orders where ${'id = ? or '.repeat(40)}id = ?`, ...Array(40).fill(1), 2],
  ]) assert.equal(ask({ ids: [1, 2, '2abc'] }, sql, ...params), 'idor', sql);
  for (const [sql, ...params] of [
    ['select * from orders where id = ? or total = ?', 1, 999], ['select * from orders where id = ? or owner_id = ?', 2, 'ali'],
    ['select * from orders where cast(id as text) = ?', '3'], ['select * from orders where id between ? and ?', 1, 1],
    ['select * from orders where not (id = ? or total = 1)', 2], ['select * from orders where id not between ? and ?', 2, 2],
    ['select * from orders where id = ? and (id = ? or total = 10)', 1, 2],
    // rows of others the app shows on purpose
    ['select * from orders where owner_id = ? or total = 1', 'sara'], ['select * from orders where owner_id = ? or owner_id = ?', 'sara', 'ali'],
  ]) assert.ok(Array.isArray(ask({ ids: [1, 2, 3], ownerId: 'sara' }, sql, ...params)), sql);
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

test("someone else's record reached through a join, a WITH or a subquery", () => {
  const db = database();
  db.exec("create table items (id integer primary key, order_id int, name text); insert into items values (7, 2, 'pen'), (8, 1, 'ink')");
  const all = (body, sql, ...params) => asAli(body, () => db.prepare(sql).all(...params));
  for (const sql of [
    'select i.name, o.total from items i join orders o on o.id = i.order_id where o.id = ?',
    'select i.name, o.total from items i join orders o on o.id = i.order_id where i.order_id = ?',
    'select * from items i left join orders o on o.id = i.order_id where i.order_id = ?',
    'select * from (select * from orders where id = ?) x',
    'with o as (select * from orders where id = ?) select * from o',
    'select name, (select total from orders where id = ?) from items',
  ]) {
    assert.equal(all({ id: 2 }, sql, 2), 'idor', sql);
    assert.ok(Array.isArray(all({ id: 1 }, sql, 1)), sql);
  }
  // the owner column of another table is no check of the order, where it leaves no order out
  db.exec('create table favorites (order_id int, owner_id text)');
  for (const sql of [
    'select o.* from orders o left join favorites f on f.order_id = o.id and f.owner_id = ? where o.id = ?',
    'select o.total, (select count(*) from favorites where owner_id = ?) n from orders o where o.id = ?',
    'select order_id from favorites where owner_id = ? union all select total from orders where id = ?',
  ]) {
    assert.equal(all({ id: 2 }, sql, 'ali', 2), 'idor', sql);
    assert.equal(all({ id: 1 }, sql, 'ali', 1).length, 1, sql);
  }
  // the app's own check, wherever it stands
  assert.deepEqual(all({ id: 2 }, 'select * from items i join orders o on o.id = i.order_id and o.owner_id = ? where o.id = ?', 'ali', 2), []);
  assert.deepEqual(all({ id: 2 }, 'select * from (select * from orders where id = ?) x where x.owner_id = ?', 2, 'ali'), []);
  assert.equal(all({ id: 2 }, 'select 1 one where not exists (select 1 from orders where id = ?)', 2).length, 0);
});

test('two tables with owners in one statement are both asked about', async () => {
  const db = database();
  db.exec("create table bills (id integer primary key, order_id int, owner_id text); insert into bills values (5, 1, 'sara'), (6, 1, 'ali')");
  wiqa.ownedBy('bills', 'owner_id', { sql: true });
  const sql = 'select * from orders o join bills b on b.order_id = o.id where o.id = ? and b.id = ?';
  const read = (order, bill) => asAli({ order_id: order, bill_id: bill }, () => db.prepare(sql).all(order, bill));
  assert.equal(read(1, 5), 'idor');
  assert.equal(read(2, 6), 'idor');
  assert.equal(read(1, 6).length, 1);
  // the same through a driver that answers later
  const ask = (text, values, callback) => {
    const rows = db.prepare(text).all(...values);
    if (!callback) return Promise.resolve({ rows });
    setImmediate(callback, null, rows);
    return undefined;
  };
  for (const [order, bill, want] of [[1, 5, 'idor'], [2, 6, 'idor'], [1, 6, 1]]) {
    const inputs = collect({ body: { order_id: order, bill_id: bill } });
    inputs.mode = 'block';
    await run(inputs, async () => {
      wiqa.setUser('ali');
      const values = [order, bill];
      const promised = await runAfter(plan(inputs, sql, values, 'sqlite'), {}, [sql, values], ask).then((r) => r.rows.length, (e) => e.finding.kind);
      assert.equal(promised, want);
      inputs.judged.clear();
      const called = await new Promise((resolve) => runAfter(plan(inputs, sql, values, 'sqlite'), {},
        [sql, values, (error, rows) => resolve(error ? error.finding.kind : rows.length)], ask));
      assert.equal(called, want);
    });
  }
});

test('ownedBy without setUser says so once, after enough requests', async () => {
  const said = [];
  const hear = (warning) => said.push(warning.message);
  process.on('warning', hear);
  const db = database();
  const anonymous = () => run(collect({ body: { id: 2 } }), () => { db.prepare('select * from orders where id = ?').all(2); db.prepare('select 1').all(); });
  for (let i = 0; i < 99; i += 1) anonymous();
  await new Promise(setImmediate);
  assert.equal(said.filter((m) => m.includes('setUser')).length, 0);
  for (let i = 0; i < 20; i += 1) anonymous();
  await new Promise(setImmediate);
  assert.equal(said.filter((m) => m.includes('setUser')).length, 1);
  wiqa.clearOwnershipRules();
  wiqa.ownedBy('orders', 'owner_id', { sql: true });
  asAli({}, () => 0);
  for (let i = 0; i < 150; i += 1) anonymous();
  await new Promise(setImmediate);
  assert.equal(said.filter((m) => m.includes('setUser')).length, 1, 'an app that calls setUser is not told');
  process.off('warning', hear);
});
