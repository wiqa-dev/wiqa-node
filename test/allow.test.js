'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const net = require('node:net');
const wiqa = require('..');

const quiet = { warn() {}, error() {} };
const listen = async (server) => { server.listen(0, '127.0.0.1'); await new Promise((r) => server.once('listening', r)); return server.address().port; };

test('internalHosts: the declared address alone passes, a URL to it or another port does not', async () => {
  const inside = http.createServer((_req, res) => res.end('in'));
  const other = http.createServer((_req, res) => res.end('in'));
  const [port, otherPort] = [await listen(inside), await listen(other)];
  const handler = wiqa.fetch(async (request) => {
    const q = new URL(request.url).searchParams;
    if (q.get('raw')) {
      await new Promise((resolve, reject) => { const s = net.connect({ host: q.get('raw'), port }, () => { s.destroy(); resolve(); }); s.on('error', reject); });
      return new Response('ok');
    }
    return fetch(q.get('url') || `http://${q.get('host')}/`);
  }, { mode: 'block', logger: quiet, internalHosts: [`127.0.0.1:${port}`, `LOCALHOST:${port}`] });
  const ask = async (query) => (await handler(new Request(`http://app.test/?${query}`))).status;
  try {
    assert.equal(await ask(`host=127.0.0.1:${port}`), 200);
    assert.equal(await ask('raw=127.0.0.1'), 200);
    assert.equal(await ask(`host=127.0.0.1:${otherPort}`), 403);
    assert.equal(await ask(`url=http://127.0.0.1:${port}/admin`), 403);
    assert.equal(await ask(`host=127.0.0.1:${port}/admin`), 403);
    assert.equal(await ask(`host=x@127.0.0.1:${port}`), 403);
    assert.equal(await ask(`host=127.0.0.1:${port}&b=//127.0.0.1/`), 403);
  } finally { for (const s of [inside, other]) { s.closeAllConnections(); s.close(); } }
  assert.throws(() => wiqa.fetch(() => {}, { internalHosts: ['10.0.0.1'] }), /host:port/);
});

test('htmlFields: only the declared field on the declared path may hold HTML', async () => {
  const handler = wiqa.fetch(() => new Response('ok'), {
    mode: 'block', logger: quiet, htmlFields: { '/admin/posts/*': ['content', 'blocks.html'] },
  });
  const ask = async (path, body) => (await handler(new Request(`http://app.test${path}`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
  }))).status;
  const html = '<iframe src="https://video.test"></iframe>';
  assert.equal(await ask('/admin/posts/7', { content: html }), 200);
  assert.equal(await ask('/admin/posts/7/', { blocks: [{ html }, { html }] }), 200);
  assert.equal(await ask('/admin/posts/7', { title: html }), 403);
  assert.equal(await ask('/admin/posts', { content: html }), 403);
  assert.equal(await ask('/admin/posts/7/comments', { content: html }), 403);
  assert.equal(await ask(`/admin/posts/7?content=${encodeURIComponent(html)}`, {}), 403);
  assert.equal(await ask('/admin/posts/7', { content: { $ne: html } }), 403);
  const form = await handler(new Request('http://app.test/admin/posts/7', { method: 'POST', body: new URLSearchParams({ 'blocks[0][html]': html }) }));
  assert.equal(form.status, 200);
  assert.throws(() => wiqa.fetch(() => {}, { htmlFields: { content: true } }), /htmlFields/);
});

test('ssrf: an address without a scheme, and the spellings fetch() accepts', async () => {
  const inside = http.createServer((_req, res) => res.end('in'));
  const port = await listen(inside);
  const handler = wiqa.fetch(async (request) => {
    const q = new URL(request.url).searchParams;
    return fetch(q.has('url') ? q.get('url') : `http://${q.get('host')}`);
  }, { mode: 'block', logger: quiet });
  const ask = async (key, value) => (await handler(new Request(`http://app.test/?${new URLSearchParams({ [key]: value })}`))).status;
  try {
    for (const host of [`127.0.0.1:${port}/x`, `127.0.0.1:${port}?x`, `localhost:${port}/x`, `x@127.0.0.1:${port}`, `a b@127.0.0.1:${port}/`,
      `\u2460\u2461\u2466.0.0.1:${port}`, `127\u30020\u30020\u30021:${port}/`, `%31%32%37.0.0.1:${port}/`, `127.0.0.1:${port}\\x`,
      `127.0.\u200b0.1:${port}`, `0177.0.0.1:${port}/`, `lo\u00adcalhost:${port}`, `${'a'.repeat(3000)}@127.0.0.1:${port}/`]) {
      assert.equal(await ask('host', host), 403, host);
    }
    for (const url of [`http:127.0.0.1:${port}`, `http:\\\\127.0.0.1:${port}\\`, ` ht\ntp://127.0.0.1:${port}/`, `http://127.1:${port}/`]) {
      assert.equal(await ask('url', url), 403, url);
    }
  } finally { inside.closeAllConnections(); inside.close(); }
});
