'use strict';
// The gaps closed so Node and Python cover the same ground: jose, Fastify streaming uploads, the body of a
// plain http server, fields that arrive with a file, and ownership on find() and on writes to many records.
// Every attack has a harmless twin that must pass.
const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { DatabaseSync } = require('node:sqlite');
const wiqa = require('..');
const { collect, run } = require('../lib/context');
const { mongoServer, orders } = require('./mongo-server');

const quiet = { warn() {}, error() {}, info() {}, log() {} };
const closers = [];
after(async () => { for (const close of closers.reverse()) await close(); });

async function listen(handler) {
  const server = handler instanceof http.Server ? handler : http.createServer(handler);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  closers.push(() => new Promise((r) => { server.closeAllConnections(); server.close(r); }));
  return `http://127.0.0.1:${server.address().port}`;
}
const kindOf = async (res) => (res.status === 403 ? (await res.json()).kind : res.status);
const json = (body) => ({ method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });

// ---------- jose ----------

function inRequest(work) {
  const notes = [];
  const inputs = collect({ path: '/' });
  inputs.notice = (f) => notes.push(f.detail);
  return run(inputs, async () => { await work(); return notes; });
}

test('jose: short and well-known HMAC secrets are reported when signing and verifying', async () => {
  const jose = await import('jose');
  const key = (s) => new TextEncoder().encode(s);
  const strong = key('k9$'.repeat(12));
  const sign = (k) => new jose.SignJWT({ sub: '1' }).setProtectedHeader({ alg: 'HS256' }).sign(k);
  assert.deepEqual(await inRequest(() => sign(key('secret'))), ['well-known-secret']);
  assert.deepEqual(await inRequest(() => sign(key('abc-1234'))), ['short-secret']);
  const weak = await sign(key('abc-1234'));
  assert.deepEqual(await inRequest(() => jose.jwtVerify(weak, key('abc-1234'))), ['short-secret']);
  assert.deepEqual(await inRequest(async () => jose.jwtVerify(await sign(strong), strong)), []);
});

test('jose: reading an unsigned token as if it were trusted is reported', async () => {
  const jose = await import('jose');
  const token = new jose.UnsecuredJWT({ sub: 'admin' }).encode();
  assert.deepEqual(await inRequest(() => jose.UnsecuredJWT.decode(token)), ['alg-none-allowed']);
});

test('jose: the app\'s own short HMAC keys outside jose are not reported', async () => {
  assert.deepEqual(await inRequest(() => crypto.subtle.importKey('raw', Buffer.from('short'), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])), []);
});

// ---------- Fastify streaming uploads ----------

const PAGE = Buffer.from('<html><script>steal()</script></html>');
const PNG = Buffer.concat([Buffer.from('89504e470d0a1a0a', 'hex'), Buffer.alloc(300_000, 7)]);
function form(content, name = 'avatar.png', fields = {}) {
  const f = new FormData();
  for (const [k, v] of Object.entries(fields)) f.append(k, v);
  f.append('avatar', new Blob([content], { type: 'image/png' }), name);
  return { method: 'POST', body: f };
}

const readers = {
  'request.file() then toBuffer()': async (req) => (await (await req.file()).toBuffer()).length,
  'request.file() read by "data" events': async (req) => {
    const { file } = await req.file();
    return new Promise((resolve, reject) => { let n = 0; file.on('data', (c) => { n += c.length; }).on('end', () => resolve(n)).on('error', reject); });
  },
  'request.file() piped': async (req) => {
    const { Writable } = require('node:stream');
    const { file } = await req.file();
    let n = 0;
    await require('node:stream/promises').pipeline(file, new Writable({ write(c, _e, cb) { n += c.length; cb(); } }));
    return n;
  },
  'request.files()': async (req) => { let n = 0; for await (const part of req.files()) n += (await part.toBuffer()).length; return n; },
  'request.parts()': async (req) => { let n = 0; for await (const part of req.parts()) if (part.file) n += (await part.toBuffer()).length; return n; },
  'request.saveRequestFiles()': async (req) => {
    const saved = await req.saveRequestFiles();
    return require('node:fs').statSync((saved.files || saved)[0].filepath).size;
  },
};

for (const [name, read] of Object.entries(readers)) {
  test(`fastify ${name}: a page named .png is refused, a real and an empty file arrive whole`, { timeout: 15000 }, async () => {
    const f = require('fastify')();
    await f.register(require('@fastify/multipart'), { limits: { fileSize: 5_000_000 } });
    await f.register(wiqa.fastify({ mode: 'block', logger: quiet }));
    f.post('/', async (req) => ({ size: await read(req) }));
    await f.listen({ port: 0, host: '127.0.0.1' });
    closers.push(() => f.close());
    const url = `http://127.0.0.1:${f.server.address().port}/`;
    assert.equal(await kindOf(await fetch(url, form(PAGE))), 'malicious-upload');
    assert.deepEqual(await (await fetch(url, form(PNG))).json(), { size: PNG.length });
    assert.deepEqual(await (await fetch(url, form(Buffer.alloc(0)))).json(), { size: 0 });
  });
}

test('fastify: fields sent with a streamed file are checked too', { timeout: 15000 }, async () => {
  const db = new DatabaseSync(':memory:');
  db.exec('CREATE TABLE t (n TEXT)');
  const f = require('fastify')();
  await f.register(require('@fastify/multipart'));
  await f.register(wiqa.fastify({ mode: 'block', logger: quiet }));
  f.post('/', async (req) => {
    const part = await req.file();
    await part.toBuffer();
    db.prepare(`SELECT * FROM t WHERE n = '${part.fields.title.value}'`).all();
    return 'ok';
  });
  await f.listen({ port: 0, host: '127.0.0.1' });
  closers.push(() => f.close());
  const url = `http://127.0.0.1:${f.server.address().port}/`;
  assert.equal(await kindOf(await fetch(url, form(PNG, 'a.png', { title: "x' OR 1=1--" }))), 'sql-injection');
  assert.equal(await kindOf(await fetch(url, form(PNG, 'a.png', { title: '<img src=x onerror=alert(1)>' }))), 'xss');
  assert.equal(await kindOf(await fetch(url, form(PNG, 'a.png', { title: 'صورة العيلة' }))), 200);
});

test('multer: a script in a field sent with the file is refused like in any other form', async () => {
  const express = require('express');
  const app = express();
  app.use(wiqa.express({ mode: 'block', logger: quiet }));
  app.post('/', require('multer')().single('avatar'), (req, res) => res.send('ok'));
  const url = await listen(http.createServer(app));
  assert.equal(await kindOf(await fetch(url, form(PNG, 'a.png', { title: '<img src=x onerror=alert(1)>' }))), 'xss');
  assert.equal(await kindOf(await fetch(url, form(PNG, 'a.png', { title: 'السعر < 100 و > 50' }))), 200);
});

// ---------- plain http ----------

const db = new DatabaseSync(':memory:');
db.exec("CREATE TABLE users (name TEXT); INSERT INTO users VALUES ('ali')");
const find = (body) => { const { name } = JSON.parse(body); return db.prepare(`SELECT * FROM users WHERE name = '${name}'`).all(); };
const bodies = {
  'data and end events': (req, res) => {
    let text = '';
    req.on('data', (c) => { text += c; });
    req.on('end', () => { res.end(JSON.stringify(find(text))); });
  },
  'for await': async (req, res) => { let text = ''; for await (const c of req) text += c; res.end(JSON.stringify(find(text))); },
  'read after a pause': async (req, res) => {
    await new Promise((r) => { setTimeout(r, 30); });
    const parts = []; for await (const c of req) parts.push(c);
    res.end(JSON.stringify(find(Buffer.concat(parts))));
  },
};
for (const [name, handler] of Object.entries(bodies)) {
  test(`plain http, body read with ${name}: injection refused, normal body arrives whole`, { timeout: 15000 }, async () => {
    const url = await listen(wiqa.http(handler, { mode: 'block', logger: quiet }));
    assert.equal(await kindOf(await fetch(url, json({ name: "x' OR '1'='1" }))), 'sql-injection');
    assert.equal(await kindOf(await fetch(url, json({ name: { $ne: '' } }))), 'nosql-operator');
    assert.deepEqual(await (await fetch(url, json({ name: 'ali' }))).json(), [{ name: 'ali' }]);
    assert.deepEqual(await (await fetch(url, json({ name: 'ali', pad: 'س'.repeat(200_000) }))).json(), [{ name: 'ali' }]);
  });
}

test('plain http: uploads and form fields are checked, big and binary bodies still arrive whole', { timeout: 20000 }, async () => {
  const size = async (req, res) => { let n = 0; for await (const c of req) n += c.length; res.end(String(n)); };
  const url = await listen(wiqa.http(size, { mode: 'block', logger: quiet, maxBody: 1000, maxUpload: 500_000 }));
  assert.equal(await kindOf(await fetch(url, form(PAGE))), 'malicious-upload');
  assert.equal(await kindOf(await fetch(url, form(PNG, 'a.png', { t: '<img src=x onerror=alert(1)>' }))), 'xss');
  assert.equal((await fetch(url, form(PNG))).status, 200);
  assert.equal(await kindOf(await fetch(url, json({ pad: 'x'.repeat(2000) }))), 'oversized-input');
  const big = Buffer.alloc(3_000_000, 1);
  const raw = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/octet-stream' }, body: big });
  assert.equal(await raw.text(), String(big.length));
  assert.equal(await (await fetch(url)).text(), '0');
});

test('plain http: a blocked call the app did not catch answers 403 and the server stays up', { timeout: 15000 }, async () => {
  const handler = (req, res) => { find(JSON.stringify({ name: new URL(req.url, 'http://x').searchParams.get('name') })); res.end('ok'); };
  const url = await listen(wiqa.http(handler, { mode: 'block', logger: quiet }));
  assert.equal(await kindOf(await fetch(`${url}/?name=${encodeURIComponent("x' OR 1=1--")}`)), 'sql-injection');
  assert.equal((await fetch(`${url}/?name=ali`)).status, 200);
});

test('express: a handler that reads the raw body with events is still inside the request', { timeout: 15000 }, async () => {
  const express = require('express');
  const app = express();
  app.use(wiqa.express({ mode: 'block', logger: quiet }));
  app.post('/', (req, res) => {
    let text = '';
    req.on('data', (c) => { text += c; });
    req.on('end', () => { find(JSON.stringify({ name: req.query.name })); res.end(text); });
  });
  const url = await listen(http.createServer(app));
  assert.equal(await kindOf(await fetch(`${url}/?name=${encodeURIComponent("x' OR 1=1--")}`, json({ a: 1 }))), 'sql-injection');
  assert.equal(await (await fetch(`${url}/?name=ali`, json({ a: 1 }))).text(), '{"a":1}');
});

// ---------- ownership on MongoDB, with the real driver ----------

test('IDOR on MongoDB: every way of reading or writing many records', { timeout: 30000 }, async (t) => {
  const { MongoClient } = require('mongodb');
  const server = await mongoServer({ orders: orders() });
  const client = new MongoClient(server.url);
  t.after(async () => { wiqa.clearOwnershipRules(); await client.close(); await server.close(); });
  const col = client.db('shop').collection('orders');
  wiqa.ownedBy('orders', 'ownerId');
  /** Runs as ali with these ids in the request. Returns 'idor' when refused, else the result. */
  const as = async (sent, work) => {
    const inputs = collect({ path: '/orders', body: sent });
    inputs.mode = 'block';
    return run(inputs, async () => {
      wiqa.setUser('ali');
      try { return await work(col); } catch (error) { if (error.finding) return error.finding.kind; throw error; }
    });
  };
  const reads = {
    toArray: (c) => c.toArray(),
    next: async (c) => { const out = []; for (let d = await c.next(); d; d = await c.next()) out.push(d); return out; },
    tryNext: async (c) => { const out = []; for (let d = await c.tryNext(); d; d = await c.tryNext()) out.push(d); return out; },
    'for await': async (c) => { const out = []; for await (const d of c) out.push(d); return out; },
    forEach: async (c) => { const out = []; await c.forEach((d) => { out.push(d); }); return out; },
    stream: async (c) => { const out = []; for await (const d of c.stream()) out.push(d); return out; },
  };
  for (const [name, read] of Object.entries(reads)) {
    await t.test(`find().${name}: someone else's record is refused, your own arrive`, async () => {
      assert.equal(await as({ id: 2001 }, (c) => read(c.find({ _id: 2001 }))), 'idor');
      assert.equal(await as({ ids: [1001, 2002] }, (c) => read(c.find({ _id: { $in: [1001, 2002] } }))), 'idor');
      assert.equal(await as({ ids: [1001, 1002, 2002] }, (c) => read(c.find({ _id: { $in: [1001, 1002, 2002] } }, { batchSize: 1 }))), 'idor');
      assert.equal((await as({ ids: [1001, 1002] }, (c) => read(c.find({ _id: { $in: [1001, 1002] } })))).length, 2);
    });
  }
  await t.test('aggregate: judged by the records it starts from, whatever it makes of them', async () => {
    for (const [name, read] of Object.entries({ ...reads, hasNext: (c) => c.hasNext() })) {
      const count = (ids) => as({ ids }, (c) => read(c.aggregate([{ $match: { _id: { $in: ids } } }, { $limit: 9 }, { $group: { _id: null } }])));
      assert.equal(await count([1001, 2002]), 'idor', name);
      if (name !== 'hasNext') assert.deepEqual(await count([1001, 1002]), [{ _id: null, n: 2 }], name);
    }
    const scoped = [{ $match: { _id: 2001 } }, { $match: { ownerId: 'ali' } }];
    assert.deepEqual(await as({ id: 2001 }, (c) => c.aggregate(scoped).toArray()), []);
    assert.equal((await as({ q: 'x' }, (c) => c.aggregate([{ $match: { customerId: 7 } }]).toArray())).length, 6);
  });
  await t.test('bulkWrite: every operation is judged before any runs', async () => {
    const own = { updateOne: { filter: { _id: 1001 }, update: { $set: { note: 'a' } } } };
    for (const his of [{ updateOne: { filter: { _id: 2001 }, update: { $set: { note: 'b' } } } }, { deleteOne: { filter: { _id: 2001 } } },
      { deleteMany: { filter: { _id: { $in: [1001, 2001] } } } }, { replaceOne: { filter: { _id: 2001 }, replacement: { total: 0 } } }]) {
      server.commands.length = 0;
      assert.equal(await as({ ids: [1001, 2001] }, (c) => c.bulkWrite([own, his])), 'idor');
      assert.ok(server.commands.every(([name]) => name === 'find'), 'nothing was written');
    }
    assert.equal((await as({ ids: [1001] }, (c) => c.bulkWrite([own]))).matchedCount, 1);
    const sent = { $ne: null };
    assert.equal(await as({ token: sent }, (c) => c.bulkWrite([{ deleteOne: { filter: { token: sent } } }])), 'nosql-injection');
  });
  await t.test('hiding the owner field with a projection does not hide the finding', async () => {
    const projection = { total: 1 };
    assert.equal(await as({ id: 2001 }, (c) => c.findOne({ _id: 2001 }, { projection })), 'idor');
    assert.equal(await as({ id: 2001 }, (c) => c.find({ _id: 2001 }, { projection }).toArray()), 'idor');
    const both = { _id: { $in: [1001, 2001] } };
    for (const seen of [{ total: 1 }, { total: 1, _id: 0 }]) {
      assert.equal(await as({ ids: [1001, 2001] }, (c) => c.find(both, { projection: seen }).toArray()), 'idor');
      assert.equal(await as({ ids: [1001, 2001] }, async (c) => { for await (const doc of c.find(both, { projection: seen })) assert.ok(doc); }), 'idor');
      assert.equal((await as({ ids: [1001, 1002] }, (c) => c.find({ _id: { $in: [1001, 1002] } }, { projection: seen }).toArray())).length, 2);
    }
    assert.deepEqual(await as({ id: 1001 }, (c) => c.findOne({ _id: 1001 }, { projection })), { _id: 1001, total: 1001 });
    assert.deepEqual(await as({ id: 1001 }, (c) => c.find({ _id: 1001 }, { projection }).toArray()), [{ _id: 1001, total: 1001 }]);
  });
  await t.test('another spelling of the same id is still that id', async () => {
    for (const id of ['02001', ' 2001', '+2001', '2001.0', '2001abc']) {
      assert.equal(await as({ id }, (c) => c.findOne({ _id: parseInt(id, 10) })), 'idor', id);
    }
    const { ObjectId } = require('mongodb');
    const inputs = collect({ path: '/orders/65F0C0FFEE65F0C0FFEE65F0' });
    assert.ok(inputs.idValues.has(String(new ObjectId('65F0C0FFEE65F0C0FFEE65F0'))));
  });
  await t.test('updateMany and deleteMany on someone else\'s ids are refused before they run', async () => {
    const before = server.commands.length;
    assert.equal(await as({ ids: [1001, 2001] }, (c) => c.deleteMany({ _id: { $in: [1001, 2001] } })), 'idor');
    assert.equal(await as({ ids: [2001] }, (c) => c.updateMany({ _id: { $in: [2001] } }, { $set: { total: 0 } })), 'idor');
    assert.ok(server.commands.slice(before).every(([name]) => name === 'find'));
    assert.equal((await as({ ids: [1003] }, (c) => c.updateMany({ _id: { $in: [1003] } }, { $set: { total: 5 } }))).modifiedCount, 1);
  });
  await t.test('$or cannot hide the id, and a filter that asks for the owner itself passes', async () => {
    assert.equal(await as({ id: 2001 }, (c) => c.findOne({ $or: [{ _id: 2001 }, { slug: 2001 }] })), 'idor');
    const shared = { _id: 2001, $or: [{ ownerId: 'ali' }, { customerId: 7 }] };
    assert.equal((await as({ id: 2001 }, (c) => c.findOne(shared))).total, 2001);
  });
  await t.test('lists pass: by customer, by nothing, and the app\'s own ids', async () => {
    assert.equal((await as({ customerId: 7 }, (c) => c.find({ customerId: 7 }).toArray())).length, 6);
    assert.equal((await as({ q: 'x' }, (c) => c.find({}).toArray())).length, 6);
    assert.equal((await as({ q: 'x' }, (c) => c.find({ _id: 2002 }).toArray())).length, 1);
  });
});

// ---------- uploads: padding and spelling ----------

const { checkUpload } = require('../lib/upload');
const judged = (filename, contentType, content) => checkUpload({ field: 'f', filename, contentType, head: Buffer.isBuffer(content) ? content : Buffer.from(content, 'latin1') });
const PNG_BYTES = '\x89PNG\r\n\x1a\n';

test('padding and spelling hide nothing in an upload', () => {
  const attacks = [
    ['s.php', 'image/png', `${'A'.repeat(200_000)}<?php echo 1;`],
    ['s.php', 'text/plain', '<? echo 1;'],
    ['a.jpg', 'image/jpeg', `${PNG_BYTES}${'\0'.repeat(200_000)}<?php echo 1;`],
    ['a.svg', 'image/svg+xml', `<svg><!--${'x'.repeat(200_000)}--><script>alert(1)</script></svg>`],
    ['a.svg', 'image/svg+xml', `<svg><!--${'x'.repeat(2_000_000)}--><g onclick="alert(1)"/></svg>`],
    ['a.svg', 'image/svg+xml', '<svg><a href="java&#115;cript:alert(1)">x</a></svg>'],
    ['a.svg', 'image/svg+xml', '<svg><a href="javascript&colon;alert(1)">x</a></svg>'],
    ['a.svg', 'image/svg+xml', '<!DOCTYPE svg [<!ENTITY j "javascript:alert(1)">]><svg><a href="&j;">x</a></svg>'],
    ['a.svg', 'image/svg+xml', Buffer.from('﻿<svg><script>alert(1)</script></svg>', 'utf16le')],
    ['a.pdf', 'application/pdf', '\xef\xbb\xbf<html><body onload=alert(1)>'],
    ['a.svg', 'image/svg+xml', `<svg><!--${'x'.repeat(2_000_000)}--><set attributeName="onclick" to="alert(1)"/></svg>`],
  ];
  for (const [name, type, content] of attacks) assert.ok(judged(name, type, content), `${name} ${String(content).slice(0, 60)}`);
});

test('ordinary files pass whatever their size', () => {
  const svg = '<svg xmlns="http://www.w3.org/2000/svg">';
  const files = [
    ['a.svg', 'image/svg+xml', `${svg}<title>javascript: the good parts, on = off</title></svg>`],
    ['a.svg', 'image/svg+xml', `${svg}<a href="/orders?a=1&amp;b=&#50;"><rect/></a></svg>`],
    ['a.svg', 'image/svg+xml', `${svg}${'<path d="M0 0L9 9"/>'.repeat(80_000)}</svg>`],
    ['a.svg', 'image/svg+xml', `${svg}${'<animate attributeName="opacity" from="0" to="1"/>'.repeat(30_000)}</svg>`],
    ['a.svg', 'image/svg+xml', `${svg}<a href="&amp;x">t</a></svg>`],
    ['a.html', 'text/html', '<p>if one = two, once = 1</p>'.repeat(60_000)],
    ['a.txt', 'text/plain', 'start with <?php_info in the docs'],
  ];
  for (const [name, type, content] of files) assert.equal(judged(name, type, content), null, String(content).slice(0, 60));
});
