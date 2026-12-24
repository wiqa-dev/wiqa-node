'use strict';
// {paths: {...}}: one path is only watched, or spared one check, and every other path is still refused.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { DatabaseSync } = require('node:sqlite');
const express = require('express');
const fastify = require('fastify');
const Koa = require('koa');
const wiqa = require('..');

const XSS = '<img src=x onerror=alert(1)>';
const SQL = "x' OR '1'='1";
const OPTIONS = { paths: { '/hooks/git': 'monitor', '/posts/*': ['xss'] } };

function watched(extra = {}) {
  const lines = [];
  return { lines, options: { mode: 'block', logger: { warn: (line) => lines.push(line), error() {} }, ...OPTIONS, ...extra } };
}
const db = new DatabaseSync(':memory:');
db.exec("create table users (name text); insert into users values ('mona')");
const search = (name) => db.prepare(`select name from users where name = '${name}'`).all().length;

/** path, query -> status, sent as written: a client library would tidy the path up. */
const raw = (port, path, method = 'GET') => new Promise((resolve, reject) => {
  http.request({ host: '127.0.0.1', port, path, method, agent: false }, (res) => { res.resume(); res.on('end', () => resolve(res.statusCode)); }).on('error', reject).end();
});
const opened = async (server) => { if (!server.listening) await new Promise((r) => server.once('listening', r)); return server.address().port; };

const APPS = {
  express: async (options) => {
    const app = express();
    app.use(wiqa.express(options));
    app.use((req, res) => res.json(search(req.query.name)));
    const server = app.listen(0, '127.0.0.1');
    return [await opened(server), () => server.close()];
  },
  koa: async (options) => {
    const app = new Koa();
    app.silent = true;
    app.use(wiqa.koa(options));
    app.use((ctx) => { ctx.body = String(search(ctx.query.name)); });
    const server = app.listen(0, '127.0.0.1');
    return [await opened(server), () => server.close()];
  },
  fastify: async (options) => {
    const app = fastify();
    await app.register(wiqa.fastify(options));
    app.get('/*', async (req) => search(req.query.name));
    await app.listen({ port: 0, host: '127.0.0.1' });
    return [app.server.address().port, () => app.close()];
  },
  http: async (options) => {
    const server = http.createServer(wiqa.http((req, res) => res.end(String(search(new URL(req.url, 'http://x').searchParams.get('name')))), options)).listen(0, '127.0.0.1');
    return [await opened(server), () => server.close()];
  },
};

for (const [name, start] of Object.entries(APPS)) {
  test(`${name}: the excepted path passes and is logged, the others are refused`, async () => {
    const { lines, options } = watched();
    const [port, close] = await start(options);
    const ask = (path, value) => raw(port, `${path}?name=${encodeURIComponent(value)}`);
    try {
      for (const value of [XSS, SQL]) {
        assert.equal(await ask('/hooks/git', value), 200);
        assert.equal(await ask('/hooks/git/', value), 200);
        assert.equal(await ask('/hooks/other', value), 403);
      }
      assert.ok(lines.some((line) => line.includes(' xss /hooks/git')) && lines.some((line) => line.includes(' sql-injection /hooks/git')));
      lines.length = 0;
      assert.equal(await ask('/posts/7', XSS), 200);
      assert.ok(lines.some((line) => line.includes(' xss /posts/7')));
      assert.equal(await ask('/posts/7', SQL), 403);
      // the same path in another spelling, and paths around it, are not excepted
      for (const path of ['/Hooks/git', '//hooks/git', '/hooks//git', '/hooks/git//', '/hooks/%67it', '/hooks%2fgit', '/hooks', '/hooks/git/x', '/x/../hooks/git',
        '/hooks/./git', '/hooks/git;a', '/posts', '/posts/', '/posts/7/x', '/posts/%2e%2e', '/posts/..', '/posts/a%2fb', '/posts/a%5cb', '/posts/a;b', '/posts/%252e%252e', '/posts/#', '/posts/%23', '/posts/%3f']) {
        assert.equal(await ask(path, XSS), 403, path);
      }
    } finally { close(); }
  });
}

test('attacks on an excepted path ban nobody, elsewhere they still do', async () => {
  const { options } = watched({ banAfter: 2, peer: () => '203.0.113.9' });
  const handler = wiqa.fetch((request) => new Response(String(search(new URL(request.url).searchParams.get('name')))), options);
  const ask = async (path, value) => (await handler(new Request(`http://app.test${path}?name=${encodeURIComponent(value)}`))).status;
  for (let i = 0; i < 5; i += 1) { assert.equal(await ask('/hooks/git', SQL), 200); assert.equal(await ask('/posts/7', XSS), 200); }
  assert.equal(await ask('/a', 'mona'), 200);
  assert.equal(await ask('/a', SQL), 403);
  assert.equal(await ask('/a', SQL), 403);
  assert.equal(await ask('/a', 'mona'), 403);
  assert.equal(await ask('/hooks/git', 'mona'), 200); // a path that is only watched refuses nobody
});

test('each check can be turned off for one path', async () => {
  const ask = async (kind, path, init, extra = {}, app = () => new Response('ok')) => {
    const { options } = watched({ paths: { '/a': [kind] }, ...extra });
    const response = await wiqa.fetch(app, options)(new Request(`http://app.test${path}`, init));
    return response.status === 500 && !(await response.text()).includes('/srv/app') ? 403 : response.status; // the leak was replaced
  };
  const post = (body, headers = {}) => ({ method: 'POST', body: JSON.stringify(body), headers: { 'content-type': 'application/json', ...headers } });
  const cases = [
    ['nosql-operator', post({ password: { $ne: 1 } })],
    ['cross-site-request', post({}, { origin: 'https://evil.test', cookie: 'a=1', 'sec-fetch-site': 'cross-site' }), { crossSite: 'block' }],
    ['error-leak', {}, {}, () => new Response('Error: x\n    at query (/srv/app/node_modules/pg/lib/client.js:1:2)\n    at run (/srv/app/a.js:1:2)', { status: 500 })],
  ];
  for (const [kind, init, extra, app] of cases) {
    const [spared, other] = [await ask(kind, '/a', init, extra, app), await ask(kind, '/b', init, extra, app)];
    assert.equal(other, 403, kind);
    assert.equal(spared, kind === 'error-leak' ? 500 : 200, kind);
  }
});

test('an excepted check spares no other check', async () => {
  const stored = new DatabaseSync(':memory:');
  stored.exec("create table t (v text); insert into t values ('x'' or ''1''=''1')");
  const app = express();
  app.use(wiqa.express(watched({ paths: { '/up': ['malicious-upload'], '/watched': 'monitor', '/a': ['sql-injection'] } }).options));
  app.post(['/up', '/watched', '/other'], express.raw({ type: '*/*' }), (req, res) => {
    const part = req.body.toString().split('name="q"\r\n\r\n')[1]?.split('\r\n')[0] ?? 'mona';
    res.json(search(part));
  });
  app.get('/a', (req, res) => {
    const { v } = stored.prepare('select v from t').get();
    res.json(stored.prepare(`select v from t where v = '${v}' or v = '${req.query.q}'`).all().length);
  });
  const server = app.listen(0, '127.0.0.1');
  const port = await opened(server);
  const part = (name, value, file = '') => `--XX\r\nContent-Disposition: form-data; name="${name}"${file}\r\n\r\n${value}\r\n`;
  const php = part('f', '<?php echo 1; ?>', '; filename="a.php"');
  const send = async (path, ...parts) => (await fetch(`http://127.0.0.1:${port}${path}`, {
    method: 'POST', body: `${parts.join('')}--XX--\r\n`, headers: { 'content-type': 'multipart/form-data; boundary=XX' },
  })).status;
  try {
    assert.equal(await send('/up', php, part('q', 'mona')), 200);
    assert.equal(await send('/other', php), 403);
    assert.equal(await send('/up', php, part('t', XSS)), 403);
    assert.equal(await send('/up', php, part('q', "x' OR '7'='7")), 403);
    assert.equal(await send('/up', '--XX\n\nx\n', part('q', "x' OR '6'='6")), 403); // read by nobody in one way
    // what a watched path let through is not learned as the app's own statement
    assert.equal(await send('/watched', php, part('q', "x' OR '5'='5")), 200);
    assert.equal(await send('/watched', part('t', 'x').replace(/\r\n$/, '\n'), part('q', "x' OR '4'='4")), 200);
    for (const n of [4, 5]) assert.equal(await send('/other', part('q', `x' OR '${n}'='${n}`)), 403, `known ${n}`);
    // the user's own text is excepted here, text the app read back is not
    assert.equal(await raw(port, `/a?q=${encodeURIComponent("y' or 'b'='b")}`), 403);
  } finally { server.close(); }
});

test('what wiqa did not read is not learned as the app\'s own', async () => {
  const { options } = watched({ maxBody: 1000, paths: { '/up': ['oversized-input'] } });
  const handler = wiqa.fetch(async (request) => new Response(String(search(
    new URL(request.url).searchParams.get('q') ?? (await request.text()).split('|')[1]))), options);
  const ask = async (path, type, body) => (await handler(new Request(`http://app.test${path}`, { method: 'POST', body, headers: { 'content-type': type } }))).status;
  const pad = 'a'.repeat(2000);
  assert.equal(await ask('/import', 'text/csv', `${pad}|x' OR 'c'='c|`), 200); // passed on unread, and noted
  assert.equal(await ask('/up', 'application/json', `{"${pad}":"|x' OR 'd'='d|"}`), 200);
  for (const n of ['c', 'd']) assert.equal(await ask(`/b?q=${encodeURIComponent(`x' OR '${n}'='${n}`)}`, 'text/plain', '-'), 403, n);
});

test('a mistake in the setting is said at start, and monitor mode stays monitor', () => {
  for (const paths of [{ 'hooks/git': 'monitor' }, { '/a': 'off' }, { '/a': [] }, { '/a': ['sqli'] }, { '/a': true }, { '/a': ['xss', 'misconfig'] }]) {
    assert.throws(() => wiqa.fetch(() => {}, { paths }), /paths/, JSON.stringify(paths));
  }
  assert.doesNotThrow(() => wiqa.fetch(() => {}, { mode: 'monitor', ...OPTIONS }));
});
