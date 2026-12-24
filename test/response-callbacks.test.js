'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { guardResponse } = require('../lib/adapters/shared');

function response() {
  return {
    headersSent: false, statusCode: 200,
    getHeaderNames: () => [], getHeaders: () => ({}), getHeader: () => undefined, removeHeader() {},
    writeHead() { return this; },
    write(_chunk, callback) { if (typeof callback === 'function') queueMicrotask(callback); return true; },
    end(_chunk, callback) { if (typeof callback === 'function') queueMicrotask(callback); return this; },
  };
}

test('response replacement preserves end and write callbacks', async () => {
  for (const send of [
    (res, cb) => res.end(cb),
    (res, cb) => res.end('private', cb),
    (res, cb) => res.write('private', cb),
  ]) {
    const res = response();
    const state = { inputs: { blocked: { kind: 'ssrf' } }, ref: 'fix_ref' };
    const engine = { checkSettings() {}, blockedResponse: () => ({ status: 403, headers: {}, body: 'blocked' }) };
    guardResponse(res, engine, state);
    await new Promise((resolve) => send(res, resolve));
  }
  assert.ok(true);
});
