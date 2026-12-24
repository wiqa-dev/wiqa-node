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

test('a query of the app with a BigInt is a query like any other', () => {
  const { check } = require('../lib/guards/mongo');
  const { collect } = require('../lib/context');
  assert.deepEqual(check({ price: { $gt: 5n } }, collect({ queryPairs: [['q', 'shoes']] }), 'mongo'), []);
  assert.doesNotThrow(() => check({ price: { $gt: 5n } }, collect({ body: { price: { $gt: '' } } }), 'mongo'));
});

test('a field the app parses after its first write is still what the user sent', () => {
  const mass = require('../lib/mass');
  const { collect } = require('../lib/context');
  const body = { profile: '{"role":"admin"}' };
  const inputs = collect({ body });
  inputs.massBody = body;
  assert.equal(mass.checkDocument(inputs, { seen: 1 }, 'mongo'), null);
  body.profile = JSON.parse(body.profile);
  assert.equal(mass.checkDocument(inputs, { role: 'admin' }, 'mongo')?.kind, 'mass-assignment');
});
