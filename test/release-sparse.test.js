'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { collect, run } = require('../lib/context');
const mass = require('../lib/mass');
const idor = require('../lib/idor');
const prisma = require('../lib/prisma');
const mongo = require('../lib/guards/mongo');
const stored = require('../lib/stored');

// Count work rather than depending on a machine's clock. A missed hole walk fails quickly.
function sparse(value) {
  const array = [];
  array[4294967294] = value;
  let visits = 0;
  const step = (key) => {
    if (/^\d+$/.test(String(key)) && ++visits > 20) throw new Error('walked empty places');
  };
  return new Proxy(array, {
    get(target, key, receiver) { step(key); return Reflect.get(target, key, receiver); },
    has(target, key) { step(key); return Reflect.has(target, key); },
  });
}

test('release 2: sparse documents and stored rows visit occupied places', () => {
  const inputs = Object.assign(collect({ body: { role: 'reader' } }), { mode: 'block', massBody: { role: 'reader' } });
  assert.equal(mass.checkDocument(inputs, sparse({ role: 'reader' }), 'write').kind, 'mass-assignment');
  stored.absorb(inputs, sparse({ name: "O'Brien" }));
  assert.ok(inputs.stored.has("O'Brien"));
});

test('release 2: sparse ID filters and Prisma groups retain their values', () => {
  const inputs = collect({ body: { ids: [7] } });
  inputs.mode = 'block';
  idor.ownedBy('fix_sparse', 'owner');
  run(inputs, () => {
    idor.setUser('reader');
    for (const spec of [ { _id: { $in: sparse(7) } }, { $and: sparse({ _id: 7 }) }, { $or: sparse({ _id: 7 }) } ]) {
      assert.ok(idor.mongoBefore({ collectionName: 'fix_sparse' }, 'find', spec));
    }
  });
  assert.deepEqual(prisma.toFilter({ AND: sparse({ id: 7 }) }), { $and: [{ id: 7 }] });
});

test('release 2: sparse bulk writes and Prisma createMany do not walk holes', async () => {
  class Collection { bulkWrite() { return Promise.resolve('saved'); } }
  mongo.patchCollectionClass(Collection);
  const inputs = Object.assign(collect({}), { mode: 'block', massBody: { role: 'reader' } });
  await run(inputs, async () => {
    assert.equal(await new Collection().bulkWrite(sparse({ insertOne: { document: { name: 'ok' } } })), 'saved');
    const operation = prisma.prisma({ $extends: (config) => config, _engineConfig: {} }).query.$allOperations;
    assert.equal(await operation({ model: 'User', operation: 'createMany', args: { data: sparse({ name: 'ok' }) }, query: async () => 'saved' }), 'saved');
  });
});

test('release 2: operator and mass equality never serialize array holes', () => {
  const sent = { $in: sparse('reader') };
  const inputs = collect({ body: sent });
  inputs.mode = 'block';
  assert.equal(mongo.check({ x: { $in: sparse('reader') } }, inputs, 'write')[0].kind, 'nosql-injection');
  inputs.massBody = { roles: sparse('reader') };
  assert.equal(mass.checkDocument(inputs, { roles: sparse('reader') }, 'write').kind, 'mass-assignment');
});
