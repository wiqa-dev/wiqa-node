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

for (const mode of ['monitor', 'block']) {
  test(`${mode}: an error page sent in pieces, each after the callback of the one before, is sent whole`, async () => {
    const http = require('node:http');
    const engine = new (require('../lib/core').Engine)({ mode, guardQueries: false, logger: { warn() {}, info() {}, error() {} } });
    const server = http.createServer((_req, res) => {
      guardResponse(res, engine, { inputs: null, ref: 'fix_ref', path: '/', ip: '', https: false });
      res.statusCode = 500;
      res.write('at pay (/srv/app/pay.js:1:2)', () => res.end(' end', () => { server.ended = true; }));
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const text = await (await fetch(`http://127.0.0.1:${server.address().port}/`)).text();
    assert.equal(text.includes('pay.js'), mode === 'monitor');
    await new Promise((resolve) => setTimeout(resolve, 20));
    assert.equal(server.ended, true);
    server.closeAllConnections(); server.close();
  });
}
