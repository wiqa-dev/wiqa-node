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

test('a big JSON body under another name is refused on every way in, NDJSON is not', async () => {
  const json = `{"pad":"${'x'.repeat(9_000_000)}","q":"<script>alert(1)</script>"}`;
  const bodies = [[json, 403], [`  \n\uFEFF ${json}`.replace('\uFEFF ', ''), 403], [`${' '.repeat(100_000)}${json}`, 403],
    ['{"a":1}\n'.repeat(1_200_000), 200], [`<a>${'x'.repeat(9_000_000)}</a>`, 200]];
  const handler = wiqa.fetch(async (request) => new Response(String((await request.text()).length)), { mode: 'block', logger: quiet, maxBody: 8_000_000 });
  for (const [body, status] of bodies) {
    for (const chunked of [false, true]) {
      const seen = [];
      const server = http.createServer(wiqa.http((req, res) => {
        let size = 0;
        req.on('data', (piece) => { size += piece.length; }).on('end', () => { seen.push(size); res.end('ok'); });
      }, { mode: 'block', logger: quiet }));
      const stream = () => new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode(body)); c.close(); } });
      await new Promise((resolve) => { server.listen(0, resolve); });
      const init = { method: 'POST', headers: { 'content-type': 'application/xml' }, ...(chunked ? { body: stream(), duplex: 'half' } : { body }) };
      const response = await fetch(`http://127.0.0.1:${server.address().port}/`, init);
      server.closeAllConnections();
      server.close();
      assert.equal(response.status, status, `${body.slice(0, 12)} chunked=${chunked}`);
      assert.deepEqual(seen, status === 200 ? [Buffer.byteLength(body)] : []);
    }
    const headers = { 'content-type': 'application/xml', 'content-length': String(Buffer.byteLength(body)) };
    const answer = await handler(new Request('http://app.test/', { method: 'POST', headers, body }));
    assert.equal(answer.status, status, `fetch ${body.slice(0, 12)}`);
    if (status === 200) assert.equal(await answer.text(), String(body.length));
  }
});
