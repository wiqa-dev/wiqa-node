'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const util = require('node:util');
const { collect, run } = require('../lib/context');
const { patch } = require('../lib/guards/load');

test('release 3: patch preserves descriptors, name, length and guarded custom promisify', async () => {
  const symbol = Symbol('own');
  let calls = 0;
  function work(text, options, callback) { calls++; callback(null, text); }
  Object.defineProperty(work, symbol, { value: ['result'], configurable: false });
  work[util.promisify.custom] = async function custom(text) { calls++; return { stdout: text, stderr: '' }; };
  const object = { work };
  patch(object, 'work', (original) => function (...args) {
    if (args[0] === 'refuse') require('../lib/context').current().handle({ kind: 'test', location: 'test', detail: 'test' });
    return original.apply(this, args);
  });
  assert.equal(object.work.length, 3);
  assert.equal(object.work.name, work.name);
  assert.deepEqual(Object.getOwnPropertyDescriptor(object.work, symbol), Object.getOwnPropertyDescriptor(work, symbol));
  assert.deepEqual(await util.promisify(object.work)('ok'), { stdout: 'ok', stderr: '' });
  const inputs = collect({}); inputs.mode = 'block';
  await run(inputs, async () => {
    await assert.rejects(async () => util.promisify(object.work)('refuse'), /blocked by wiqa/);
  });
  assert.equal(calls, 1);
});

test('release 3: Node exec and fs keep their promisified result shapes', async () => {
  const cp = require('node:child_process');
  const fs = require('node:fs');
  const original = { exec: cp.exec, execFile: cp.execFile, readFile: fs.readFile };
  require('..').installGuards();
  for (const [name, fn] of Object.entries(original)) {
    const wrapped = name === 'readFile' ? fs[name] : cp[name];
    assert.equal(wrapped.length, fn.length);
    for (const symbol of Object.getOwnPropertySymbols(fn)) assert.ok(Object.hasOwn(wrapped, symbol));
  }
  assert.deepEqual(await util.promisify(cp.exec)('echo fix_ok').then((r) => Object.keys(r).sort()), ['stderr', 'stdout']);
  assert.equal(typeof await util.promisify(fs.readFile)(__filename, 'utf8'), 'string');
});
