'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { collect, run } = require('../lib/context');
const { guardFetch } = require('../lib/guards/ssrf');

for (const target of ['http://127.0.0.1:9100/done', 'http://127.0.0.1:9101/done', 'http://127.0.0.2:9100/done']) {
  test(`release 6: declared redirect to ${target}`, async () => {
    let calls = 0;
    const fetch = guardFetch(async () => ++calls === 1 ? new Response(null, { status: 302, headers: { location: target } }) : new Response('ok'));
    const inputs = collect({ body: { host: '127.0.0.1:9100' } });
    inputs.mode = 'block'; inputs.internalHosts.add('127.0.0.1:9100'); inputs.internalHosts.add('127.0.0.2:9100');
    await run(inputs, async () => {
      const request = fetch('http://127.0.0.1:9100/start');
      if (target === 'http://127.0.0.1:9100/done') assert.equal(await (await request).text(), 'ok');
      else { await assert.rejects(request, /ssrf/); assert.equal(calls, 1); }
    });
  });
}

for (const location of ['http://example.com/done', 'http://127.0.0.1/done', 'http://[invalid']) {
  test(`release fetch cleanup: redirected bodies are cancelled on ${location}`, async () => {
    let cancelled = 0;
    let calls = 0;
    const fetch = guardFetch(async () => ++calls === 1 ? new Response(new ReadableStream({ cancel() { cancelled++; } }), { status: 302, headers: { location } }) : new Response('ok'));
    const inputs = collect({ body: { host: 'example.com' } }); inputs.mode = 'block';
    await run(inputs, () => fetch('http://example.com/start').catch(() => {}));
    assert.equal(cancelled, 1);
  });
}
