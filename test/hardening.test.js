'use strict';
// Regression tests for the red-team review before the first npm release. Each test is one bypass that
// was found and closed: padding the request, over-long values, a spoofed Host header, redirects, multipart
// text fields, cookies and custom headers, raw bodies, Windows paths, and wiqa's own slow regexes.
// Payloads are inert: blocked calls never run and nothing leaves the machine.
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const wiqa = require('..');
const express = require('express');
const { DatabaseSync } = require('node:sqlite');
const { RequestInputs, run, collect } = require('../lib/context');
const mongo = require('../lib/guards/mongo');
const ssrf = require('../lib/guards/ssrf');

const quiet = { warn() {}, error() {}, info() {} };
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'wiqa-hard-'));
const FILES = path.join(TMP, 'files');
fs.mkdirSync(FILES);
fs.writeFileSync(path.join(FILES, 'a.txt'), 'A');
fs.writeFileSync(path.join(TMP, 'secret.txt'), 'SECRET');

const db = new DatabaseSync(':memory:');
db.exec("CREATE TABLE users (name TEXT); INSERT INTO users VALUES ('ali'), ('mona');");
const search = (name) => db.prepare(`SELECT name FROM users WHERE name = '${name}'`).all().map((r) => r.name);

function appWith(extra = (app) => app) {
  const app = express();
  app.use(express.json({ limit: '20mb' }));
  app.use(express.urlencoded({ extended: true, limit: '20mb', parameterLimit: 100_000 }));
  app.use(wiqa.express({ mode: 'block', logger: quiet })); // after the body parsers, as the README says
  app.post('/search', (req, res) => res.json(search(req.body.name)));
  app.get('/search', (req, res) => res.json(search(req.query.name)));
  app.get('/file', (req, res) => res.send(fs.readFileSync(path.resolve(FILES, req.query.name), 'utf8')));
  extra(app);
  return app;
}

async function serve(app, fn) {
  const server = http.createServer(app);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try { return await fn(`http://127.0.0.1:${server.address().port}`); } finally { server.close(); }
}

const post = (url, body, headers = {}) => fetch(url, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) });
const ATTACK = "x' OR 1=1--";

test('padding the request with thousands of values does not hide an injection', async () => {
  await serve(appWith(), async (url) => {
    const pad = Array.from({ length: 5_000 }, (_, i) => `p${i}`);
    assert.equal((await post(`${url}/search`, { pad, name: ATTACK })).status, 403);
    assert.deepEqual(await (await post(`${url}/search`, { pad, name: 'ali' })).json(), ['ali']);
  });
});

test('a value longer than any old cap is still checked whole', async () => {
  await serve(appWith(), async (url) => {
    assert.equal((await post(`${url}/search`, { name: `${'a'.repeat(20_000)}${ATTACK}` })).status, 403);
  });
});

test('a statement padded past the engine\'s old 200k limit is still judged', async () => {
  await serve(appWith(), async (url) => {
    assert.equal((await post(`${url}/search`, { name: `${'a'.repeat(250_000)}${ATTACK}` })).status, 403);
    assert.deepEqual(await (await post(`${url}/search`, { name: 'a'.repeat(250_000) })).json(), []);
  });
});

test('a request too deep to inspect is refused, an ordinary nested one passes', async () => {
  await serve(appWith(), async (url) => {
    let deep = ATTACK;
    for (let i = 0; i < 300; i += 1) deep = [deep];
    assert.equal((await post(`${url}/search`, { deep, name: 'ali' })).status, 403);
    assert.equal((await post(`${url}/search`, { a: { b: { c: [1, 2, { d: 'x' }] } }, name: 'ali' })).status, 200);
  });
});

test('Windows paths written with forward slashes or a long prefix are caught after path.resolve', { skip: process.platform !== 'win32' }, async () => {
  await serve(appWith(), async (url) => {
    const secret = path.join(TMP, 'secret.txt');
    for (const name of [secret.replaceAll('\\', '/'), secret.replace(/^[A-Z]:/, '').replaceAll('\\', '/'), `//?/${secret.replaceAll('\\', '/')}`]) {
      assert.equal((await fetch(`${url}/file?name=${encodeURIComponent(name)}`)).status, 403, name);
    }
    assert.equal(await (await fetch(`${url}/file?name=a.txt`)).text(), 'A');
  });
});

test('a spoofed Host header does not switch SSRF protection off', () => {
  const inputs = new RequestInputs('/fetch');
  inputs.strings = ['http://169.254.169.254/latest/'];
  inputs.mode = 'block';
  assert.ok(ssrf.hostsOf(inputs).has('169.254.169.254'));
});

test('a redirect from a public page to the metadata address is stopped', async () => {
  const calls = [];
  const fakeFetch = async (url) => {
    calls.push(String(url));
    if (String(url).startsWith('http://93.184.216.34')) return new Response('', { status: 302, headers: { location: 'http://169.254.169.254/latest/meta-data/' } });
    return new Response('secret', { status: 200 });
  };
  const guarded = ssrf.guardFetch(fakeFetch);
  const inputs = new RequestInputs('/preview');
  inputs.strings = ['http://93.184.216.34/page'];
  inputs.mode = 'block';
  await assert.rejects(run(inputs, () => guarded('http://93.184.216.34/page')), { name: 'WiqaBlocked' });
  assert.deepEqual(calls, ['http://93.184.216.34/page']);

  const ok = new RequestInputs('/preview');
  ok.strings = ['http://93.184.216.34/page'];
  ok.mode = 'block';
  const safeFetch = async (url) => (String(url).endsWith('/page')
    ? new Response('', { status: 301, headers: { location: '/moved' } }) : new Response('fine', { status: 200 }));
  const res = await run(ok, () => ssrf.guardFetch(safeFetch)('http://93.184.216.34/page'));
  assert.equal(await res.text(), 'fine');
});

test('multipart text fields filled by multer after wiqa ran are checked', async () => {
  const multer = require('multer');
  const upload = multer({ storage: multer.memoryStorage() });
  await serve(appWith((app) => app.post('/mp', upload.none(), (req, res) => res.json(search(req.body.name)))), async (url) => {
    const form = (name) => { const f = new FormData(); f.append('name', name); return f; };
    assert.equal((await fetch(`${url}/mp`, { method: 'POST', body: form(ATTACK) })).status, 403);
    assert.deepEqual(await (await fetch(`${url}/mp`, { method: 'POST', body: form('ali') })).json(), ['ali']);
  });
});

test('wiqa mounted before the body parser still sees the body', async () => {
  const app = express();
  app.use(wiqa.express({ mode: 'block', logger: quiet }));
  app.use(express.json());
  app.post('/search', (req, res) => res.json(search(req.body.name)));
  await serve(app, async (url) => {
    assert.equal((await post(`${url}/search`, { name: ATTACK })).status, 403);
    let deep = ATTACK;
    for (let i = 0; i < 300; i += 1) deep = [deep];
    assert.equal((await post(`${url}/search`, { deep, name: 'ali' })).status, 403);
  });
});

test('cookies, custom headers, base64 cursors and JSON inside a parameter are tracked', async () => {
  await serve(appWith((app) => {
    app.get('/tenant', (req, res) => res.json(search(String(req.headers['x-tenant']))));
    app.get('/cookie', (req, res) => res.json(search(decodeURIComponent(String(req.headers.cookie).split('=')[1]))));
    app.get('/page', (req, res) => res.json(search(Buffer.from(req.query.cursor, 'base64').toString())));
    app.get('/filter', (req, res) => res.json(search(JSON.parse(req.query.f).name)));
    app.get('/trim', (req, res) => res.json(search(req.query.name.trim())));
  }), async (url) => {
    assert.equal((await fetch(`${url}/tenant`, { headers: { 'x-tenant': ATTACK } })).status, 403);
    assert.equal((await fetch(`${url}/cookie`, { headers: { cookie: `tenant=${encodeURIComponent(ATTACK)}` } })).status, 403);
    assert.equal((await fetch(`${url}/page?cursor=${Buffer.from(ATTACK).toString('base64')}`)).status, 403);
    assert.equal((await fetch(`${url}/filter?f=${encodeURIComponent(JSON.stringify({ name: ATTACK }))}`)).status, 403);
    assert.equal((await fetch(`${url}/trim?name=${encodeURIComponent(` ${ATTACK} `)}`)).status, 403);
    assert.deepEqual(await (await fetch(`${url}/tenant`, { headers: { 'x-tenant': 'ali' } })).json(), ['ali']);
    assert.deepEqual(await (await fetch(`${url}/page?cursor=${Buffer.from('ali').toString('base64')}`)).json(), ['ali']);
  });
});

test('padding cannot push the real value past a limit: cookies, base64, JSON fields, Mongo filters', async () => {
  const tenantCookie = (header) => decodeURIComponent(String(header).split('; ').find((c) => c.startsWith('tenant=')).slice(7));
  await serve(appWith((app) => {
    app.get('/cookie', (req, res) => res.json(search(tenantCookie(req.headers.cookie))));
    app.get('/page', (req, res) => res.json(search(Buffer.from(req.query.cursor, 'base64').toString().trim())));
    app.post('/filters', (req, res) => res.json(search(JSON.parse(req.body.f300).name)));
  }), async (url) => {
    const dummies = Array.from({ length: 200 }, (_, i) => `c${i}=v${i}`).join('; ');
    assert.equal((await fetch(`${url}/cookie`, { headers: { cookie: `${dummies}; tenant=${encodeURIComponent(ATTACK)}` } })).status, 403);
    const longCursor = Buffer.from(`${ATTACK}${' '.repeat(6_000)}`).toString('base64');
    assert.equal((await fetch(`${url}/page?cursor=${encodeURIComponent(longCursor)}`)).status, 403);
    const fields = Object.fromEntries(Array.from({ length: 300 }, (_, i) => [`f${i}`, '{}']));
    fields.f300 = JSON.stringify({ name: ATTACK });
    assert.equal((await post(`${url}/filters`, fields)).status, 403);
  });
  const body = { tags: Array.from({ length: 6_000 }, (_, i) => `t${i}`), password: { $ne: '' } };
  const inputs = collect({ body, path: '/login' });
  // the app writes its own $all around the user's long list, then copies the password field over
  const spec = { active: true, tags: { $all: body.tags }, password: body.password };
  assert.ok(mongo.check(spec, inputs, 'mongo.users.find').some((f) => f.kind === 'nosql-injection'));
});

test('prose that mentions a regex and JSON Schema keys are not blocked; $regex abuse still is', async () => {
  await serve(appWith((app) => app.post('/note', (req, res) => res.json({ ok: true }))), async (url) => {
    assert.equal((await post(`${url}/note`, { body: 'my regex is (a+)+ which is slow' })).status, 200);
    assert.equal((await post(`${url}/note`, { schema: { $schema: 'https://json-schema.org/draft/2020-12/schema', $ref: '#/a' } })).status, 200);
    assert.equal((await post(`${url}/note`, { q: '(a+)+$' })).status, 403);
    assert.equal((await post(`${url}/note`, { password: { $ne: null } })).status, 403);
  });
});

test('upload markup checks stay fast on crafted files and see SVG animation and XHTML script', () => {
  const { checkUpload } = require('../lib/upload');
  const file = (filename, content) => ({ field: 'f', filename, contentType: '', head: Buffer.from(content) });
  const started = Date.now();
  assert.equal(checkUpload(file('a.svg', `<svg>${'<a'.repeat(32_000)}`)), null);
  assert.equal(checkUpload(file('a.html', `<html>${'<a\t'.repeat(32_000)}`)), null);
  assert.ok(Date.now() - started < 500, `took ${Date.now() - started} ms`);
  assert.ok(checkUpload(file('a.svg', '<svg><set attributeName="onmouseover" to="alert(1)"/></svg>')));
  assert.ok(checkUpload(file('a.svg', '<svg><a><animate attributeName="href" values="javascript:alert(1)"/></a></svg>')));
  assert.ok(checkUpload(file('a.xml', '<x:script xmlns:x="http://www.w3.org/1999/xhtml">alert(1)</x:script>')));
  assert.ok(checkUpload(file('a.png', 'GIF89a/*<script>alert(1)</script>*/')));
  assert.ok(checkUpload(file('a.svg', '<svg title="<" onload="alert(1)"></svg>')));
  assert.equal(checkUpload(file('a.svg', '<svg><title>javascript: is a scheme</title></svg>')), null);
});

test('error-leak check stays fast on a page that echoes "at a at a ..."', () => {
  const { leakDetail } = require('../lib/response');
  const started = Date.now();
  leakDetail('at a '.repeat(50_000));
  assert.ok(Date.now() - started < 500);
  assert.equal(leakDetail('Error: x\n    at handler (/app/routes/orders.js:42:13)'), 'stack-frame');
});

test('nested and GraphQL login forms count as login attempts', () => {
  const { isLoginAttempt, loginAccounts } = require('../lib/response');
  assert.ok(isLoginAttempt({ user: { email: 'a@b.co', password: 'x' } }));
  assert.ok(isLoginAttempt({ query: 'mutation', variables: { input: { email: 'a@b.co', password: 'x' } } }));
  assert.ok(isLoginAttempt({ passphrase: 'x' }));
  assert.deepEqual(loginAccounts({ user: { email: 'A@b.co', password: 'x' } }), ['a@b.co']);
  assert.ok(!isLoginAttempt({ title: 'hello' }));
});

test('vm code that wraps user text is caught', () => {
  const vm = require('node:vm');
  const inputs = new RequestInputs('/calc');
  inputs.strings = ['process.exit(1)'];
  inputs.mode = 'block';
  assert.throws(() => run(inputs, () => vm.runInNewContext('(process.exit(1))')), { name: 'WiqaBlocked' });
});
