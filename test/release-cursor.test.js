'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const wiqa = require('..');
const { collect, run } = require('../lib/context');
const { mongoServer } = require('./mongo-server');
const { MongoClient } = require('mongodb');

for (const method of ['toArray', 'iterate', 'forEach']) {
  test(`release 5: ${method} checks hidden owners once per buffered batch`, async () => {
    const docs = Array.from({ length: 200 }, (_, n) => ({ _id: n + 1, owner: 'reader', value: n }));
    const server = await mongoServer({ fix_cursor: docs });
    const client = await new MongoClient(server.url).connect();
    try {
      wiqa.ownedBy('fix_cursor', 'owner');
      const inputs = collect({ body: { ids: docs.map((d) => d._id) } }); inputs.mode = 'block';
      await run(inputs, async () => {
        wiqa.setUser('reader');
        const cursor = client.db('fix_release').collection('fix_cursor').find({ _id: { $in: docs.map((d) => d._id) } }, { projection: { value: 1 }, batchSize: 101 });
        let count = 0;
        if (method === 'toArray') count = (await cursor.toArray()).length;
        else if (method === 'forEach') await cursor.forEach(() => count++);
        else for await (const doc of cursor) { assert.ok(doc); count++; }
        assert.equal(count, 200);
      });
      assert.equal(server.commands.filter(([name]) => name === 'find').length, 3);
    } finally { await client.close(); await server.close(); }
  });
}

test('release 5: a hidden foreign owner is refused before any batch document is delivered', async () => {
  const server = await mongoServer({ fix_cursor: [{ _id: 1, owner: 'reader' }, { _id: 2, owner: 'other' }] });
  const client = await new MongoClient(server.url).connect();
  try {
    wiqa.ownedBy('fix_cursor', 'owner');
    const inputs = collect({ body: { ids: [1, 2] } }); inputs.mode = 'block';
    let delivered = 0;
    await run(inputs, async () => {
      wiqa.setUser('reader');
      await assert.rejects(async () => {
        for await (const doc of client.db('fix_release').collection('fix_cursor').find({ _id: { $in: [1, 2] } }, { projection: { value: 1 } })) delivered++;
      }, /idor/);
    });
    assert.equal(delivered, 0);
  } finally { await client.close(); await server.close(); }
});

test('release 5: caught batch refusals cannot expose buffered documents', async () => {
  const server = await mongoServer({ fix_cursor: [{ _id: 1, owner: 'other', value: 'private' }] });
  const client = await new MongoClient(server.url).connect();
  try {
    wiqa.ownedBy('fix_cursor', 'owner');
    const inputs = collect({ body: { id: 1 } }); inputs.mode = 'block';
    await run(inputs, async () => {
      wiqa.setUser('reader');
      const cursor = client.db('fix_release').collection('fix_cursor').find({ _id: 1 }, { projection: { value: 1 } });
      await assert.rejects(cursor.next(), /idor/);
      assert.throws(() => cursor.readBufferedDocuments(), /idor/);
      await assert.rejects(cursor.next(), /idor/);
    });
  } finally { await client.close(); await server.close(); }
});
