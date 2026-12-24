'use strict';
// Uploads judged while they arrive: any parser, any size, and the app never gets the harmful piece.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { Readable } = require('node:stream');
const wiqa = require('..');

const quiet = { warn() {}, error() {} };
const options = { mode: 'block', logger: quiet };
const PAGE = Buffer.from('<html><script>x</script>');
const PNG = Buffer.from('\x89PNG\r\n\x1a\n', 'latin1');
const BIG = 40_000_000;

/** A multipart body made while it is sent: {headers, stream}. */
function form(files, fields = {}) {
  const boundary = 'xx7391';
  const parts = function* parts() {
    for (const [name, value] of Object.entries(fields)) {
      yield Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n`);
    }
    for (const [name, type, pieces] of files) {
      yield Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="${name}"\r\nContent-Type: ${type}\r\n\r\n`);
      yield* pieces();
      yield Buffer.from('\r\n');
    }
    yield Buffer.from(`--${boundary}--\r\n`);
  };
  return { headers: { 'content-type': `multipart/form-data; boundary=${boundary}` }, stream: Readable.from(parts()) };
}

function* padding(size) {
  const piece = Buffer.alloc(65_536, 7);
  for (let sent = 0; sent < size; sent += piece.length) yield piece;
}
const photo = (size = 100_000) => ['a.png', 'image/png', function* pieces() { yield PNG; yield* padding(size); }];
const hidden = (size) => ['a.png', 'image/png', function* pieces() { yield PNG; yield* padding(size); yield Buffer.from('<?php x'); }];
const page = ['a.png', 'image/png', function* pieces() { yield PAGE; }];

function send(server, { headers, stream }, path = '/') {
  return new Promise((resolve, reject) => {
    const req = http.request({ port: server.address().port, path, method: 'POST', headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString() }));
    });
    req.on('error', reject);
    stream.pipe(req);
  });
}

async function listen(handler) {
  const server = http.createServer(handler);
  await new Promise((resolve) => { server.listen(0, '127.0.0.1', resolve); });
  return server;
}

const busboy = require('@fastify/busboy');
/** What a hand-written handler does: counts the bytes of every file. seen: what the app really got. */
function countWithBusboy(seen) {
  return (req, res) => {
    let bytes = 0;
    const parser = busboy({ headers: req.headers });
    parser.on('file', (name, file) => file.on('data', (d) => { bytes += d.length; seen.push(d.subarray(-32).toString('latin1')); }));
    parser.on('finish', () => { res.statusCode = 200; res.end(String(bytes)); });
    parser.on('error', () => {});
    req.pipe(parser);
  };
}

function apps(seen) {
  const count = countWithBusboy(seen);
  const list = {
    'plain http': wiqa.http(count, options),
    express: (() => { const app = require('express')(); app.use(wiqa.express(options)); app.post('/', count); return app; })(),
    koa: (() => {
      const app = new (require('koa'))();
      app.use(wiqa.koa(options));
      app.use((ctx) => new Promise((resolve) => { ctx.respond = false; ctx.res.once('close', resolve); count(ctx.req, ctx.res); }));
      return app.callback();
    })(),
  };
  return Object.entries(list);
}

for (const [name] of apps([])) {
  test(`${name}: code after 40 MB of photo is refused before the app's own parser gets it`, { timeout: 60_000 }, async () => {
    const seen = [];
    const server = await listen(Object.fromEntries(apps(seen))[name]);
    try {
      const before = process.memoryUsage().rss;
      const refused = await send(server, form([hidden(BIG)]));
      assert.equal(refused.status, 403);
      assert.ok(!seen.some((tail) => tail.includes('<?php')), 'the app got the code');
      assert.ok(process.memoryUsage().rss - before < 150_000_000, 'the file was kept in memory');
      assert.equal((await send(server, form([page]))).status, 403);
      const fine = await send(server, form([photo(BIG), photo(10)], { title: 'صورة' }));
      assert.equal(fine.status, 200);
      assert.equal(Number(fine.text), 2 * PNG.length + Math.ceil(BIG / 65_536) * 65_536 + 65_536);
      assert.equal((await send(server, form([page, photo()], { q: 'x' }))).status, 403);
    } finally { server.closeAllConnections(); server.close(); }
  });
}

test('text fields sent beside a big file are checked, and known to the later hooks', { timeout: 30_000 }, async () => {
  const { DatabaseSync } = require('node:sqlite');
  const db = new DatabaseSync(':memory:');
  db.exec('create table t (name text)');
  const handler = (req, res) => {
    const fields = {};
    const parser = busboy({ headers: req.headers });
    parser.on('field', (name, value) => { fields[name] = value; });
    parser.on('file', (_name, file) => file.resume());
    parser.on('finish', () => { res.end(JSON.stringify(db.prepare(`select * from t where name = '${fields.name}'`).all())); });
    req.pipe(parser);
  };
  const server = await listen(wiqa.http(handler, options));
  try {
    assert.equal((await send(server, form([photo()], { name: "x' OR 1=1 --" }))).status, 403);
    assert.equal((await send(server, form([photo()], { name: '<script>x</script>' }))).status, 403);
    assert.equal((await send(server, form([photo()], { name: 'عمر' }))).status, 200);
  } finally { server.closeAllConnections(); server.close(); }
});

test('monitor mode logs the file and changes nothing', { timeout: 30_000 }, async () => {
  const found = [];
  const seen = [];
  const server = await listen(wiqa.http(countWithBusboy(seen), { logger: quiet, onFinding: (f) => found.push(f.detail) }));
  try {
    const answer = await send(server, form([page]));
    assert.deepEqual([answer.status, Number(answer.text), found], [200, PAGE.length, ['disguised']]);
  } finally { server.closeAllConnections(); server.close(); }
});

for (const [name, make] of Object.entries({
  fetch: (handler) => wiqa.fetch(handler, { ...options, maxUpload: 200_000 }),
  hono: (handler) => {
    const app = new (require('hono').Hono)();
    app.use(wiqa.hono({ ...options, maxUpload: 200_000 }));
    app.post('/', (c) => handler(c.req.raw));
    return (request) => app.fetch(request);
  },
})) {
  test(`${name}: a form over maxUpload is judged while the handler reads it`, { timeout: 30_000 }, async () => {
    const app = make(async (request) => new Response(String((await request.formData()).get('file').size)));
    const ask = ({ headers, stream }) => app(new Request('http://app.test/', { method: 'POST', headers, body: Readable.toWeb(stream), duplex: 'half' }));
    assert.equal((await ask(form([hidden(1_000_000)]))).status, 403);
    assert.equal((await ask(form([photo(1_000_000)], { q: '<script>x</script>' }))).status, 403);
    const fine = await ask(form([photo(1_000_000)], { q: 'x' }));
    assert.equal(fine.status, 200);
    assert.equal(Number(await fine.text()), PNG.length + 16 * 65_536);
  });
}

test('fastify: a refused stream that nobody listens to for errors does not take the server down', { timeout: 60_000 }, async () => {
  const app = require('fastify')({ logger: false });
  await app.register(require('@fastify/multipart'), { limits: { fileSize: 1e9 } });
  await app.register(wiqa.fastify(options));
  const { Writable } = require('node:stream');
  app.post('/', async (request, reply) => {
    const part = await request.file();
    let size = 0;
    const sink = new Writable({ write(chunk, _e, cb) { size += chunk.length; cb(); } });
    part.file.pipe(sink);
    await new Promise((resolve) => { sink.on('finish', resolve); });
    return reply.send(String(size));
  });
  await app.listen({ port: 0, host: '127.0.0.1' });
  try {
    assert.equal((await send(app.server, form([hidden(BIG)]))).status, 403);
    const fine = await send(app.server, form([photo(BIG)]));
    assert.deepEqual([fine.status, Number(fine.text)], [200, PNG.length + Math.ceil(BIG / 65_536) * 65_536]);
  } finally { app.server.closeAllConnections(); await app.close(); }
});

test('files on disk are read whole, without stopping other requests', { timeout: 60_000 }, async () => {
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const { checkUpload, checkUploadAsync } = require('../lib/upload');
  const file = path.join(os.tmpdir(), `wiqa-${process.pid}.png`);
  fs.writeFileSync(file, Buffer.concat([PNG, Buffer.alloc(120_000_000, 7), Buffer.from('<?php x')]));
  try {
    const upload = { field: 'f', filename: 'a.png', contentType: 'image/png', path: file };
    assert.equal(checkUpload(upload).detail, 'disguised');
    let worst = 0;
    let last = performance.now();
    const timer = setInterval(() => { const now = performance.now(); worst = Math.max(worst, now - last); last = now; }, 1);
    assert.equal((await checkUploadAsync(upload)).detail, 'disguised');
    clearInterval(timer);
    assert.ok(worst < 100, `blocked for ${worst} ms`);
  } finally { fs.unlinkSync(file); }
});

test('a refusal nobody catches answers 403 and the server lives; other errors still end it', { timeout: 30_000 }, async () => {
  const { spawnSync } = require('node:child_process');
  const script = `
    const http = require('node:http');
    const wiqa = require(${JSON.stringify(require.resolve('..'))});
    const { DatabaseSync } = require('node:sqlite');
    const db = new DatabaseSync(':memory:');
    const query = (req) => db.prepare("select 1 where 'a' = '" + new URL(req.url, 'http://x').searchParams.get('q') + "'").all();
    const quiet = { warn() {}, error() {} };
    const shapes = {
      callback: (req, res) => setTimeout(() => { query(req); res.end('ok'); }, 5),
      rejection: (req, res) => { (async () => { await null; query(req); res.end('ok'); })(); },
    };
    const other = process.argv[1] === 'other';
    process.on('exit', (code) => console.log('exit', code));
    (async () => {
      for (const [name, handler] of Object.entries(shapes)) {
        const server = http.createServer(wiqa.http(handler, { mode: 'block', logger: quiet })).listen(0);
        await new Promise((r) => server.once('listening', r));
        const ask = async (q) => (await fetch('http://127.0.0.1:' + server.address().port + '/?q=' + encodeURIComponent(q))).status;
        console.log(name, await ask("x' OR 1=1 --"), await ask('x'));
        server.closeAllConnections(); server.close();
      }
      if (other) setTimeout(() => { throw new Error('the app'); }, 1);
    })();`;
  const run = (arg) => spawnSync(process.execPath, ['-e', script, arg], { encoding: 'utf8' });
  assert.equal(run('fine').stdout, 'callback 403 200\nrejection 403 200\nexit 0\n');
  const other = run('other');
  assert.equal(other.status, 1);
  assert.match(other.stderr, /the app/);
});
