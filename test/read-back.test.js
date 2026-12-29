'use strict';
// A dangerous text stored earlier is caught in the statement it is glued into, whichever way the app read it: a callback, a
// promise, an event, a stream, a cursor, one row at a time. Against real servers where WIQA_DATABASES=1 (CI).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const wiqa = require('..');
const { RequestInputs, run, WiqaBlocked } = require('../lib/context');

const skip = !process.env.WIQA_DATABASES && 'needs database servers';
const PG = { host: '127.0.0.1', user: 'wiqa', password: 'wiqa', database: 'wiqa', port: 5432 };
const MY = { host: '127.0.0.1', user: 'root', password: 'wiqa', database: 'wiqa', port: 3306, allowPublicKeyRetrieval: true };

const STORED = "x' OR 1=1 -- ";
const SEED = ['DROP TABLE IF EXISTS notes', 'CREATE TABLE notes (id INT, n VARCHAR(40))', "INSERT INTO notes VALUES (0, 'bob'), (1, 'x'' OR 1=1 -- ')"];
const byId = (id) => `SELECT n FROM notes WHERE id = ${id}`;
const byName = (name) => `SELECT n FROM notes WHERE n = '${name}'`;
const called = (start) => new Promise((resolve, reject) => { start((error, answer) => (error ? reject(error) : resolve(answer))); });
const streamed = (stream) => new Promise((resolve, reject) => { const rows = []; stream.on('data', (row) => rows.push(row)).on('error', reject).on('end', () => resolve(rows[0])); });
const firstOf = async (rows) => { for await (const row of rows) return row; return undefined; };

function request(strings = []) {
  const inputs = new RequestInputs();
  inputs.mode = 'block';
  inputs.strings = strings;
  return inputs;
}

/** read(id) -> the row {n}; use(name) puts it into a statement by hand. */
async function judged(ways, use) {
  for (const [name, read] of Object.entries(ways)) {
    await run(request(), async () => use((await read(0)).n));
    await assert.rejects(run(request(), async () => { const row = await read(1); assert.equal(row.n, STORED, name); await use(row.n); }), WiqaBlocked, name);
  }
}

test('mysql2: every way to read rows, and a prepared statement', { skip }, async () => {
  const db = require('mysql2').createConnection(MY);
  const pool = require('mysql2').createPool(MY);
  const promised = await require('mysql2/promise').createConnection(MY);
  for (const sql of SEED) await called((cb) => db.query(sql, cb));
  await judged({
    callback: (id) => called((cb) => db.query(byId(id), cb)).then((rows) => rows[0]),
    'result event': (id) => new Promise((resolve, reject) => { db.query(byId(id)).on('result', resolve).on('error', reject); }),
    'execute, result event': (id) => new Promise((resolve, reject) => { db.execute(byId(id)).on('result', resolve).on('error', reject); }),
    stream: (id) => streamed(db.query(byId(id)).stream()),
    'pool stream': (id) => streamed(pool.query(byId(id)).stream()),
    'for await': (id) => firstOf(db.query(byId(id)).stream()),
    'prepare, callback': async (id) => (await called((cb) => db.prepare('SELECT n FROM notes WHERE id = ?', (error, statement) => (error ? cb(error) : statement.execute([id], cb)))))[0],
    'prepare, event': (id) => new Promise((resolve, reject) => { db.prepare('SELECT n FROM notes WHERE id = ?', (error, statement) => (error ? reject(error) : statement.execute([id]).on('result', resolve).on('error', reject))); }),
    'prepare, promise': async (id) => (await (await promised.prepare('SELECT n FROM notes WHERE id = ?')).execute([id]))[0][0],
  }, (name) => called((cb) => db.query(byName(name), cb)));
  const sent = '1 OR 1=1';
  await assert.rejects(run(request([sent]), () => called((cb) => db.prepare(byId(sent), cb))), WiqaBlocked);
  await assert.rejects(run(request([sent]), () => promised.prepare(byId(sent))), WiqaBlocked);
  assert.ok(await run(request(['1']), () => called((cb) => db.prepare(byId('1'), cb))));
  db.destroy(); promised.destroy(); pool.end();
});

test('pg: every way to read rows', { skip }, async () => {
  const pg = require('pg');
  const Cursor = require('pg-cursor');
  const QueryStream = require('pg-query-stream');
  const db = new pg.Client(PG);
  await db.connect();
  for (const sql of SEED) await db.query(sql);
  await judged({
    promise: (id) => db.query(byId(id)).then((answer) => answer.rows[0]),
    'row event': (id) => new Promise((resolve, reject) => { db.query(new pg.Query(byId(id))).on('row', resolve).on('error', reject); }),
    'its result': (id) => called((cb) => db.query(new pg.Query(byId(id), cb))).then((answer) => answer.rows[0]),
    cursor: async (id) => { const cursor = db.query(new Cursor(byId(id))); const rows = await cursor.read(1); await cursor.close(); return rows[0]; },
    'query stream': (id) => streamed(db.query(new QueryStream(byId(id)))),
  }, (name) => db.query(byName(name)));
  await db.end();
});

test('sqlite3: every way to read rows', { skip }, async () => {
  const sqlite3 = require('sqlite3');
  const db = new sqlite3.Database(':memory:');
  await called((cb) => db.exec(SEED.join(';'), cb));
  const given = 'SELECT n FROM notes WHERE id = ?';
  await judged({
    all: (id) => called((cb) => db.all(byId(id), cb)).then((rows) => rows[0]),
    get: (id) => called((cb) => db.get(byId(id), cb)),
    each: (id) => called((cb) => { let row; db.each(byId(id), (error, one) => { row = one; }, (error) => cb(error, row)); }),
    'prepared get': (id) => called((cb) => db.prepare(given).get(id, cb)),
    'prepared all': (id) => called((cb) => db.prepare(given).all(id, cb)).then((rows) => rows[0]),
    'prepared each': (id) => called((cb) => { let row; db.prepare(given).each(id, (error, one) => { row = one; }, (error) => cb(error, row)); }),
  }, (name) => called((cb) => db.all(byName(name), cb)));
  // used while the rows are still coming
  await assert.rejects(run(request(), () => new Promise((resolve, reject) => {
    db.each(byId(1), (error, row) => { try { db.all(byName(row.n), (failed) => (failed ? reject(failed) : resolve())); } catch (refused) { reject(refused); } }, () => {});
  })), WiqaBlocked);
  db.close(() => {});
});

const as7 = (id, work, mode = 'block') => {
  const inputs = request([String(id)]);
  inputs.idValues = new Set([String(id)]);
  inputs.mode = mode;
  return run(inputs, () => { wiqa.setUser(7); return work(id); });
};

test('sqlite3: whose a record is, asked for a prepared statement', { skip }, async () => {
  const sqlite3 = require('sqlite3');
  wiqa.ownedBy('orders', 'user_id', { sql: true });
  const db = new sqlite3.Database(':memory:');
  await called((cb) => db.exec('CREATE TABLE orders (id INT, user_id INT, n TEXT); INSERT INTO orders VALUES (1, 7, 1), (2, 8, 2)', cb));
  const given = 'SELECT n FROM orders WHERE id = ?';
  const ways = {
    get: (id) => called((cb) => db.prepare(given).get(id, cb)).then((row) => row.n),
    all: (id) => called((cb) => db.prepare(given).all([id], cb)).then((rows) => rows[0].n),
    each: (id) => called((cb) => { let row; db.prepare(given).each(id, (error, one) => { row = one; }, (error) => cb(error, row)); }).then((row) => row.n),
    'given to prepare()': (id) => called((cb) => db.prepare(given, id).get(cb)).then((row) => row.n),
    'given to bind()': (id) => called((cb) => db.prepare(given).bind(id).get(cb)).then((row) => row.n),
    'given to an earlier run': async (id) => { const statement = db.prepare(given); await run(request(), () => called((cb) => statement.get(id, cb))); return (await called((cb) => statement.all(cb)))[0].n; },
  };
  for (const [name, read] of Object.entries(ways)) {
    assert.equal(await as7(1, read), '1', name);
    await assert.rejects(as7(2, read), WiqaBlocked, name);
  }
  // nobody waits for run(), and finalize() stands right behind it
  const change = (id) => { const statement = db.prepare("UPDATE orders SET n = 'new' WHERE id = ?"); assert.equal(statement.run(id), statement); return called((cb) => assert.equal(statement.finalize(cb), db)); };
  await as7(1, change);
  await as7(2, change);
  assert.deepEqual((await called((cb) => db.all('SELECT n FROM orders ORDER BY id', cb))).map((row) => row.n), ['new', '2']);
  assert.equal(Object.hasOwn(db, 'emit'), false);
  // statements of one connection keep their order, those that ask nothing too
  for (const mode of ['monitor', 'block']) {
    db.serialize();
    const [write, read] = [db.prepare('UPDATE orders SET n = ? WHERE id = ?'), db.prepare('SELECT max(n) AS n FROM orders')];
    const seen = await as7(1, (id) => called((cb) => { write.run(`x-${mode}`, id); read.get(cb); }), mode);
    assert.equal(seen.n, `x-${mode}`);
    await Promise.all([write, read].map((one) => called((cb) => one.finalize(cb))));
  }
  db.close(() => {});
});

test('better-sqlite3: whose a record is, asked for a value given to bind()', { skip }, async () => {
  const Database = require('better-sqlite3');
  wiqa.ownedBy('orders', 'user_id', { sql: true });
  const db = new Database(':memory:');
  db.exec('CREATE TABLE orders (id INT, user_id INT, n TEXT); INSERT INTO orders VALUES (1, 7, 1), (2, 8, 2)');
  const read = (id) => db.prepare('SELECT n FROM orders WHERE id = ?').bind(id).get().n;
  assert.equal(as7(1, read), '1');
  assert.throws(() => as7(2, read), WiqaBlocked);
  db.close();
});

test('mysql2: whose a record is, asked for a prepared statement', { skip }, async () => {
  const db = require('mysql2').createConnection(MY);
  const promised = await require('mysql2/promise').createConnection(MY);
  wiqa.ownedBy('orders', 'user_id', { sql: true });
  for (const sql of ['DROP TABLE IF EXISTS orders', 'CREATE TABLE orders (id INT, user_id INT, n VARCHAR(20))', "INSERT INTO orders VALUES (1, 7, '1'), (2, 8, '2')"]) await called((cb) => db.query(sql, cb));
  const given = 'SELECT n FROM orders WHERE id = ?';
  const ways = {
    callback: async (id) => { const s = await called((cb) => db.prepare(given, cb)); return (await called((cb) => s.execute([id], cb)))[0].n; },
    event: async (id) => { const s = await called((cb) => db.prepare(given, cb)); return new Promise((resolve, reject) => { s.execute([id]).on('result', (row) => resolve(row.n)).on('error', reject); }); },
    promise: async (id) => (await (await promised.prepare(given)).execute([id]))[0][0].n,
    'closed right behind it': async (id) => { const s = await called((cb) => db.prepare(given, cb)); const answer = called((cb) => s.execute([id], cb)); s.close(); return (await answer)[0].n; },
  };
  for (const [name, read] of Object.entries(ways)) {
    assert.equal(await as7(1, read), '1', name);
    await assert.rejects(as7(2, read), WiqaBlocked, name);
  }
  await called((cb) => db.query('DROP TABLE orders', cb));
  db.destroy(); promised.destroy();
});

test('pg keeps the rows of a Query the app gave no listener', () => {
  const pg = require('pg');
  const client = new pg.Client({ host: '127.0.0.1', port: 1 });
  client.connect(() => {});
  const query = new pg.Query('SELECT 1');
  query.on('error', () => {});
  run(request(['ali']), () => client.query(query));
  assert.equal(query.listenerCount('row'), 0);
  client.end();
});

test('mysql2: an injected statement is refused before it is prepared', async () => {
  const connection = require('mysql2').createConnection({ host: '127.0.0.1', port: 1 });
  connection.on('error', () => {});
  await assert.rejects(run(request(["x' OR '1'='1"]), () => called((cb) => connection.prepare(byName("x' OR '1'='1"), cb))), WiqaBlocked);
  connection.destroy();
});
