'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { collect } = require('../lib/context');
const { watchParts } = require('../lib/adapters/body');

test('release 1: parts judge fresh fields without enumerating their history', async () => {
  let walks = 0;
  const fields = new Proxy({}, { ownKeys(target) { walks++; return Reflect.ownKeys(target); } });
  const request = {
    isMultipart: () => true,
    async *parts() {
      for (let n = 0; n < 300; n++) {
        const part = { type: 'field', fieldname: `f${n}`, value: `v${n}`, fields };
        fields[part.fieldname] = part;
        yield part;
      }
      for (const value of ['one', 'two']) yield { type: 'field', fieldname: 'repeated', value, fields };
    },
  };
  const inputs = collect({});
  watchParts(request, inputs, () => {});
  let count = 0;
  for await (const part of request.parts()) { count++; assert.ok(inputs.strings.includes(part.value)); }
  assert.equal(count, 302);
  assert.ok(walks <= 1, `enumerated history ${walks} times`);
  assert.deepEqual(inputs.lateBody().repeated, ['one', 'two']);
});

test('release 1: file-only reads judge every repeated field value', async () => {
  const inputs = collect({}); inputs.mode = 'block';
  const request = { isMultipart: () => true, file: async () => ({ fields: { q: [
    { type: 'field', fieldname: 'q', value: '<script>0</script>' },
    { type: 'field', fieldname: 'q', value: 'safe' },
  ] } }) };
  watchParts(request, inputs, () => {});
  await assert.rejects(request.file(), /xss/);
});

test('release 1: parsed JSON values in later parts join the request', async () => {
  const inputs = collect({});
  const request = { isMultipart: () => true, async *parts() {
    yield { type: 'field', fieldname: 'a', value: 'first' };
    yield { type: 'field', fieldname: 'b', value: { nested: 'fresh user value' } };
  } };
  watchParts(request, inputs, () => {});
  for await (const part of request.parts()) void inputs.strings;
  assert.ok(inputs.strings.includes('fresh user value'));
});
