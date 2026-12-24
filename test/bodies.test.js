'use strict';
// Bodies written so that wiqa and the app's parser could read them differently, and big bodies of every type.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const express = require('express');
const multer = require('multer');
const wiqa = require('..');

const quiet = { warn() {}, error() {}, info() {} };

async function ask(server, headers, body) {
  await new Promise((resolve) => { server.listen(0, resolve); });
  try {
    const response = await fetch(`http://127.0.0.1:${server.address().port}/`, { method: 'POST', headers, body });
    return response.status;
  } finally { server.closeAllConnections(); server.close(); }
}

test('a boundary hidden in another parameter does not hide a file', async () => {
  const body = '--BB\r\nContent-Disposition: form-data; name="f"; filename="a.png"\r\n\r\n<html><script>x</script>\r\n--BB--\r\n';
  for (const type of ['multipart/form-data; boundary=BB', 'multipart/form-data; x="boundary=AAA"; boundary=BB']) {
    let reached = false;
    const app = express().use(wiqa.express({ mode: 'block', logger: quiet }))
      .post('/', multer().any(), (_req, res) => { reached = true; res.end('ok'); });
    assert.equal(await ask(http.createServer(app), { 'content-type': type }, body), 403, type);
    assert.equal(reached, false);
  }
});

test('plain http: a big CSV import goes on whole, a big JSON body is refused', async () => {
  const body = 'name,total\n'.repeat(900_000); // over the 8 MB limit
  for (const [type, status] of [['text/csv', 200], ['application/x-ndjson', 200], ['application/json', 403], ['text/plain', 403]]) {
    let size = 0;
    const server = http.createServer(wiqa.http((req, res) => {
      req.on('data', (piece) => { size += piece.length; }).on('end', () => res.end('ok'));
    }, { mode: 'block', logger: quiet }));
    assert.equal(await ask(server, { 'content-type': type }, body), status, type);
    if (status === 200) assert.equal(size, body.length);
  }
});
