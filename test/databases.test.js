'use strict';
// Every driver and ORM against a real server: PostgreSQL, MySQL and MongoDB. Runs where WIQA_DATABASES=1 (CI).
// The ORMs are not dev dependencies: CI adds them (see .github/workflows/tests.yml), a missing one is skipped.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const wiqa = require('..');
const { collect, run } = require('../lib/context');

const skip = !process.env.WIQA_DATABASES && 'needs database servers';
const PG = { host: '127.0.0.1', user: 'wiqa', password: 'wiqa', database: 'wiqa', port: 5432 };
// a throwaway server on this machine: its key may be asked for without TLS
const MY = { host: '127.0.0.1', user: 'root', password: 'wiqa', database: 'wiqa', port: 3306, allowPublicKeyRetrieval: true };
const MONGO = 'mongodb://127.0.0.1:27017/wiqa';
const ROWS = [[1, 'ali', 10], [2, 'sara', 20], [3, 'ali', 30]];
const ATTACK = '1 OR 1=1';

wiqa.installGuards();
test.beforeEach(() => { wiqa.clearOwnershipRules(); wiqa.ownedBy('orders', 'owner_id', { sql: true }); });

const optional = (name) => { try { return require(name); } catch { return null; } };
const without = (name) => skip || (!optional(name) && `${name} is not installed`);

function asAli(body, work) {
  const inputs = collect({ body });
  inputs.mode = 'block';
  return run(inputs, async () => {
    wiqa.setUser('ali');
    try { return await work(); } catch (error) {
      for (let e = error; e; e = e.cause || e.original || e.parent) if (e.finding) return e.finding.kind;
      throw error;
    }
  });
}

/** ask(sql, params) -> rows */
async function judge(ask, mark = '?', whole = mark === '$1' ? 'INTEGER' : 'SIGNED') {
  await ask('DROP TABLE IF EXISTS orders', []);
  await ask('CREATE TABLE orders (id INT PRIMARY KEY, owner_id VARCHAR(20), total INT)', []);
  for (const [id, owner, total] of ROWS) await ask(`INSERT INTO orders VALUES (${id}, '${owner}', ${total})`, []);
  const ali = (body, sql, ...params) => asAli(body, () => ask(sql, params));
  const total = async () => Number((await ask('SELECT SUM(total) AS n FROM orders', []))[0].n);

  assert.equal(await ali({ id: ATTACK }, `DELETE FROM orders WHERE id = ${ATTACK}`), 'sql-injection');
  assert.equal(await ali({ id: 2 }, `SELECT total FROM orders WHERE id = ${mark}`, 2), 'idor');
  assert.equal(await ali({ id: 2 }, `UPDATE orders SET total = 0 WHERE id = ${mark}`, 2), 'idor');
  assert.equal(await ali({ id: 2 }, `DELETE FROM orders WHERE id = ${mark}`, 2), 'idor');
  for (const [where, his, own] of [[`id = ${mark} OR total = 999`, 2, 1], [`CAST(id AS CHAR(20)) = ${mark}`, '2', '1'], [`id BETWEEN 1 AND ${mark}`, 2, 1],
    [`id = CAST(${mark} AS ${whole})`, '2', '1']]) {
    assert.equal(await ali({ id: 2 }, `DELETE FROM orders WHERE ${where}`, his), 'idor', where);
    assert.equal((await ali({ id: 1 }, `SELECT total FROM orders WHERE ${where}`, own))[0].total, 10, where);
  }
  assert.equal(await total(), 60);
  assert.equal((await ali({ id: 1 }, `SELECT total FROM orders WHERE id = ${mark}`, 1))[0].total, 10);
  await ali({ id: 3 }, `UPDATE orders SET total = 31 WHERE id = ${mark}`, 3);
  assert.equal(await total(), 61);
  assert.equal((await ali({ id: 2 }, 'SELECT id FROM orders')).length, 3);
}

test('pg: client, pool, callback', { skip }, async () => {
  const pg = require('pg');
  const client = new pg.Client(PG);
  await client.connect();
  await judge(async (sql, params) => (await client.query(sql, params)).rows, '$1');
  await judge((sql, params) => new Promise((resolve, reject) => {
    client.query(sql, params, (error, result) => (error ? reject(error) : resolve(result.rows)));
  }), '$1');
  await client.end();
  const pool = new pg.Pool(PG);
  await judge(async (sql, params) => (await pool.query({ text: sql, values: params })).rows, '$1');
  await pool.end();
});

test('mysql2: callback and promise, query and execute', { skip }, async () => {
  const connection = require('mysql2').createConnection(MY);
  for (const method of ['query', 'execute']) {
    await judge((sql, params) => new Promise((resolve, reject) => {
      connection[method](sql, params, (error, rows) => (error ? reject(error) : resolve(rows)));
    }));
  }
  connection.end();
  const pool = require('mysql2/promise').createPool(MY);
  for (const method of ['query', 'execute']) await judge(async (sql, params) => (await pool[method](sql, params))[0]);
  await pool.end();
});

test('statements sent together in a transaction keep their order', { skip }, async () => {
  const pg = require('pg');
  const client = new pg.Client(PG);
  await client.connect();
  await judge(async (sql, params) => (await client.query(sql, params)).rows, '$1');
  // not awaited one by one: the driver runs them in the order they were sent
  const sent = await asAli({ id: 1 }, () => Promise.all([
    client.query('BEGIN'), client.query('UPDATE orders SET total = 11 WHERE id = $1', [1]),
    client.query('SELECT total FROM orders WHERE owner_id = $1 ORDER BY id', ['ali']), client.query('ROLLBACK'),
  ]));
  assert.equal(sent[2].rows[0].total, 11);
  assert.equal((await client.query('SELECT total FROM orders WHERE id = 1')).rows[0].total, 10);
  await client.end();
});

test('sequelize: bulk update and destroy, loaded records', { skip: without('sequelize') }, async () => {
  const { Sequelize, DataTypes } = optional('sequelize');
  for (const [dialect, at] of [['postgres', PG], ['mysql', MY]]) {
    const db = new Sequelize(at.database, at.user, at.password, { host: at.host, port: at.port, dialect, logging: false, dialectOptions: dialect === 'mysql' ? { allowPublicKeyRetrieval: true } : {} });
    const Order = db.define('Order', {
      id: { type: DataTypes.INTEGER, primaryKey: true }, ownerId: { type: DataTypes.STRING, field: 'owner_id' }, total: DataTypes.INTEGER,
    }, { tableName: 'orders', timestamps: false });
    wiqa.clearOwnershipRules();
    wiqa.ownedBy(Order, 'ownerId');
    await Order.sync({ force: true });
    await Order.bulkCreate(ROWS.map(([id, ownerId, total]) => ({ id, ownerId, total })));
    assert.equal(await asAli({ id: 2 }, () => Order.update({ total: 0 }, { where: { id: 2 } })), 'idor', dialect);
    assert.equal(await asAli({ ids: [1, 2] }, () => Order.destroy({ where: { id: [1, 2] } })), 'idor', dialect);
    assert.equal(await asAli({ id: 2 }, () => Order.findByPk(2)), 'idor', dialect);
    assert.equal((await asAli({ id: 1 }, () => Order.findByPk(1))).total, 10);
    assert.equal(Number(await Order.sum('total')), 60);
    await asAli({ id: 1 }, () => Order.update({ total: 11 }, { where: { id: 1 } }));
    assert.equal(Number(await Order.sum('total')), 61);
    await db.close();
  }
});

test('knex', { skip: without('knex') }, async () => {
  const db = optional('knex')({ client: 'pg', connection: PG });
  try {
    await judge(async (sql, params) => (await db.raw(sql, params)).rows, '?', 'INTEGER');
    assert.equal(await asAli({ id: 2 }, () => db('orders').where({ id: 2 }).update({ total: 0 })), 'idor');
    assert.equal(await asAli({ id: 1 }, () => db('orders').where({ id: 1 }).update({ total: 5 })), 1);
  } finally { await db.destroy(); }
});

test('mongodb driver', { skip }, async () => {
  const { MongoClient } = require('mongodb');
  const client = await new MongoClient(MONGO).connect();
  const orders = client.db().collection('orders');
  wiqa.clearOwnershipRules();
  wiqa.ownedBy('orders', 'owner_id');
  await orders.deleteMany({});
  await orders.insertMany(ROWS.map(([_id, owner_id, total]) => ({ _id, owner_id, total })));
  const own = { updateOne: { filter: { _id: 1 }, update: { $inc: { total: 1 } } } };
  const count = (ids) => orders.aggregate([{ $match: { _id: { $in: ids } } }, { $count: 'n' }]).toArray();
  const operator = { $ne: null };
  assert.equal(await asAli({ t: operator }, () => orders.findOne({ total: operator })), 'nosql-injection');
  assert.equal(await asAli({ id: 2 }, () => orders.findOne({ _id: 2 })), 'idor');
  assert.equal(await asAli({ ids: [1, 2] }, () => orders.bulkWrite([own, { deleteOne: { filter: { _id: 2 } } }])), 'idor');
  assert.equal(await asAli({ ids: [1, 2] }, () => count([1, 2])), 'idor');
  assert.equal(await orders.countDocuments(), 3);
  assert.equal((await orders.findOne({ _id: 1 })).total, 10);
  assert.equal((await asAli({ id: 1 }, () => orders.bulkWrite([own]))).modifiedCount, 1);
  assert.equal((await asAli({ ids: [1, 3] }, () => count([1, 3])))[0].n, 2);
  await client.close();
});

test('mongoose', { skip: without('mongoose') }, async () => {
  const mongoose = optional('mongoose');
  await mongoose.connect(MONGO);
  const Order = mongoose.model('Order', new mongoose.Schema({ _id: Number, owner_id: String, total: Number }), 'orders');
  wiqa.clearOwnershipRules();
  wiqa.ownedBy('orders', 'owner_id');
  await Order.deleteMany({});
  await Order.insertMany(ROWS.map(([_id, owner_id, total]) => ({ _id, owner_id, total })));
  assert.equal(await asAli({ id: 2 }, () => Order.findById(2)), 'idor');
  assert.equal(await asAli({ id: 2 }, () => Order.updateOne({ _id: 2 }, { total: 0 })), 'idor');
  assert.equal(await asAli({ ids: [1, 2] }, () => Order.aggregate([{ $match: { _id: { $in: [1, 2] } } }])), 'idor');
  assert.equal((await asAli({ id: 1 }, () => Order.findById(1))).total, 10);
  await mongoose.disconnect();
});

test('mysql2 without a callback: events and streams wait for the owner too', { skip }, async () => {
  const mysql = require('mysql2');
  const pool = mysql.createPool({ ...MY, connectionLimit: 1 });
  const conn = mysql.createConnection(MY);
  const viaEvents = (db, method) => (sql, params) => new Promise((resolve, reject) => {
    const rows = [];
    const command = db[method](sql, params);
    command.on('error', reject);
    command.on('result', (row) => rows.push(row));
    command.on('end', () => resolve(rows));
  });
  await judge(viaEvents(conn, 'query'));
  await judge(viaEvents(conn, 'execute'));
  await judge(viaEvents(pool, 'query')); // one connection: a refusal that did not give it back would hang here
  await judge(async (sql, params) => {
    if (!/^select/i.test(sql)) return viaEvents(conn, 'query')(sql, params);
    const rows = [];
    for await (const row of conn.query(sql, params).stream()) rows.push(row);
    return rows;
  });
  // what is sent together keeps its order
  const order = [];
  await asAli({ id: 1 }, () => new Promise((resolve, reject) => {
    for (const n of [1, 2, 3]) {
      const sql = n === 1 ? 'SELECT total FROM orders WHERE id = ?' : 'SELECT ?';
      conn.query(sql, [1]).on('error', reject).on('end', () => { order.push(n); if (n === 3) resolve(); });
    }
  }));
  assert.deepEqual(order, [1, 2, 3]);
  conn.end();
  pool.end();
});
