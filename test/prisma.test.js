'use strict';
// wiqa.prisma(): the same calls were run against Prisma 7.10 on a real PostgreSQL (PGlite). Here a small
// client with Prisma's $extends contract keeps the behaviour pinned without installing Prisma.
const test = require('node:test');
const assert = require('node:assert/strict');
const wiqa = require('..');
const { collect, run, WiqaBlocked } = require('../lib/context');
const { setUser, ownedBy, clearRules } = require('../lib/idor');

const ROWS = [{ id: 1001, ownerId: 'ali', item: 'book' }, { id: 2001, ownerId: 'sara', item: 'laptop' }];
const pick = (row, select) => (select ? Object.fromEntries(Object.keys(select).map((k) => [k, row[k]])) : { ...row });
const matches = (row, where = {}) => Object.entries(where).every(([k, v]) => (k === 'OR' ? v.some((w) => matches(row, w))
  : v && typeof v === 'object' && !(k in row) ? matches(row, v)
    : v && v.in ? v.in.includes(row[k]) : v && typeof v === 'object' ? true : row[k] === v));

function client(log = []) {
  const many = ({ where, select, take } = {}) => ROWS.filter((r) => matches(r, where)).slice(0, take).map((r) => pick(r, select));
  const one = (args) => many(args)[0] || null;
  const base = {
    findUnique: async (a) => one(a), findFirst: async (a) => one(a), findMany: async (a) => many(a),
    update: async (a) => { log.push('update'); return one(a); }, deleteMany: async () => { log.push('deleteMany'); return { count: 1 }; },
  };
  const self = {
    order: base,
    $extends({ query }) {
      const wrapped = Object.fromEntries(Object.entries(base).map(([operation, fn]) => [operation,
        (args) => query.$allOperations({ model: 'Order', operation, args, query: fn })]));
      const raw = Object.fromEntries(['$queryRawUnsafe', '$runCommandRaw'].map((operation) => [operation,
        (...args) => query.$allOperations({ operation, args: operation === '$runCommandRaw' ? args[0] : args, query: async () => [] })]));
      return { ...self, ...raw, order: wrapped };
    },
  };
  return self;
}

function asAli(facts, fn) {
  const inputs = collect(facts);
  inputs.mode = 'block';
  return run(inputs, async () => { setUser('ali'); return fn(); });
}
const refused = (kind) => (error) => error instanceof WiqaBlocked && error.finding.kind === kind;

test.beforeEach(() => ownedBy('Order', 'ownerId'));
test.afterEach(clearRules);

test('an operator object from the request is refused in a where', async () => {
  const { order } = wiqa.prisma(client());
  for (const body of [{ item: { not: null } }, { item: { contains: '' } }, { OR: [{ id: { gt: 0 } }] }]) {
    await assert.rejects(asAli({ body }, () => order.findMany({ where: body })), refused('nosql-injection'));
    await assert.rejects(asAli({ body }, () => order.findMany({ where: { AND: [structuredClone(body)] } })), refused('nosql-injection'));
  }
});

test('operators the app wrote, and plain values from the request, pass', async () => {
  const { order } = wiqa.prisma(client());
  const body = { q: 'boo', item: 'book' };
  await asAli({ body }, () => order.findMany({ where: { item: { contains: body.q } } }));
  assert.equal((await asAli({ body }, () => order.findMany({ where: { item: body.item } }))).length, 1);
});

test("another user's record named in the URL is refused, read or written", async () => {
  const log = [];
  const { order } = wiqa.prisma(client(log));
  const his = { path: '/orders/2001' };
  await assert.rejects(asAli(his, () => order.findUnique({ where: { id: 2001 } })), refused('idor'));
  await assert.rejects(asAli(his, () => order.findUnique({ where: { id: 2001 }, select: { item: true } })), refused('idor'));
  await assert.rejects(asAli(his, () => order.findUnique({ where: { id_item: { id: 2001, item: 'laptop' } } })), refused('idor'));
  await assert.rejects(asAli(his, () => order.update({ where: { id: 2001 }, data: {} })), refused('idor'));
  await assert.rejects(asAli({ body: { ids: [1001, 2001] } }, () => order.deleteMany({ where: { id: { in: [1001, 2001] } } })), refused('idor'));
  assert.deepEqual(log, [], 'no write ran');
});

test('own records, lists and app-scoped queries pass', async () => {
  const log = [];
  const { order } = wiqa.prisma(client(log));
  const mine = { path: '/orders/1001' };
  assert.deepEqual(await asAli(mine, () => order.findUnique({ where: { id: 1001 }, select: { item: true } })), { item: 'book' });
  await asAli(mine, () => order.update({ where: { id: 1001 }, data: {} }));
  await asAli(mine, () => order.findFirst({ where: { id: 1001, ownerId: 'ali' } }));
  await asAli(mine, () => order.findMany({ where: { OR: [{ ownerId: 'ali' }, { item: 'gift' }] } }));
  assert.equal((await asAli({ path: '/orders' }, () => order.findMany())).length, 2);
  assert.deepEqual(log, ['update']);
});

test('without a driver adapter, raw statements are judged in the client', async () => {
  const prisma = wiqa.prisma(client());
  const q = "x' OR 1=1 --";
  await assert.rejects(asAli({ body: { q } }, () => prisma.$queryRawUnsafe(`select * from t where a = '${q}'`)), refused('sql-injection'));
  assert.deepEqual(await asAli({ body: { q } }, () => prisma.$queryRawUnsafe('select * from t where a = $1', q)), []);
  const body = { name: { $ne: null } };
  await assert.rejects(asAli({ body }, () => prisma.$runCommandRaw({ find: 'users', filter: { name: body.name } })), refused('nosql-injection'));
  assert.deepEqual(await asAli({ body: { name: 'ali' } }, () => prisma.$runCommandRaw({ find: 'users', filter: { name: { $ne: null } } })), []);
});

test('outside a request nothing changes, and a wrong argument is refused', async () => {
  assert.equal((await wiqa.prisma(client()).order.findMany({ where: { item: { not: null } } })).length, 2);
  assert.throws(() => wiqa.prisma({}), TypeError);
});
