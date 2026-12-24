'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const util = require('node:util');
const cp = require('node:child_process');
const wiqa = require('..');
const { collect, run } = require('../lib/context');
const mongo = require('../lib/guards/mongo');
wiqa.installGuards();

test('release 4: fs refusals use promises, callbacks and synchronous throws', async () => {
  const path = '../../fix_missing.txt';
  const inputs = collect({ body: { path } }); inputs.mode = 'block';
  await run(inputs, async () => {
    let result;
    assert.doesNotThrow(() => { result = fs.promises.readFile(path); });
    await assert.rejects(result, /blocked by wiqa/);
    await new Promise((resolve, reject) => {
      try { fs.readFile(path, (error) => { try { assert.equal(error.finding.kind, 'path-traversal'); resolve(); } catch (e) { reject(e); } }); }
      catch (error) { reject(error); }
    });
    assert.throws(() => fs.readFileSync(path), /blocked by wiqa/);
  });
});

test('release 4: Mongo promise refusals reject without running the driver', async () => {
  let calls = 0;
  class Collection {
    findOne() { calls++; return Promise.resolve(null); }
    find() { calls++; return {}; }
    insertOne() { calls++; return Promise.resolve({}); }
  }
  mongo.patchCollectionClass(Collection);
  const operator = { $ne: 'unused' };
  const inputs = Object.assign(collect({ body: { operator, role: 'reader' } }), { mode: 'block', massAssignment: 'block', massBody: { role: 'reader' } });
  await run(inputs, async () => {
    let result;
    assert.doesNotThrow(() => { result = new Collection().findOne({ x: operator }); });
    await assert.rejects(result, /blocked by wiqa/);
    await assert.rejects(new Collection().insertOne({ role: 'reader' }), /blocked by wiqa/);
    assert.throws(() => new Collection().find({ x: operator }), /blocked by wiqa/);
  });
  assert.equal(calls, 0);
});

test('release 4: custom promisified commands reject without a synchronous throw', async () => {
  const command = 'echo fix_ok & echo fix_noop';
  const inputs = collect({ body: { command: '& echo fix_noop' } }); inputs.mode = 'block';
  await run(inputs, async () => {
    let result;
    assert.doesNotThrow(() => { result = util.promisify(cp.exec)(command); });
    await assert.rejects(result, /blocked by wiqa/);
  });
});
