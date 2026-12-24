'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { RequestInputs } = require('../lib/context');
const stored = require('../lib/stored');

test('lazy thenables are returned without starting their query', () => {
  let runs = 0;
  const builder = { toSQL() { return 'select 1'; }, then() { runs++; } };
  const result = stored.watchRead(new RequestInputs(), [], () => builder);
  assert.equal(result, builder);
  assert.equal(runs, 0);
});

test('a body getter that makes a new object at every read is taken in once', () => {
  const inputs = new RequestInputs();
  inputs.lateBody = () => ({ role: 'admin' });
  for (let i = 0; i < 5; i += 1) void inputs.strings;
  assert.equal(inputs.roots.length, 1);
});

test('a body the parser puts in place of an empty one is read', () => {
  const inputs = new RequestInputs();
  const req = { body: {} };
  inputs.lateBody = () => req.body;
  void inputs.strings;
  req.body = { name: 'typed later', filter: { $ne: '' } };
  assert.ok(inputs.strings.includes('typed later'));
  assert.equal(inputs.operatorValues.length, 1);
});
