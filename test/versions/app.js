'use strict';
// One scenario in one process, for run.js: LIB (the library under test, installed in the working folder), MODE (off, monitor
// or block). Prints RESULT {results, depths, warnings}: what the app answered to a harmless and to an attacking input.
const fs = require('node:fs');
const path = require('node:path');
const { createRequire } = require('node:module');
const probes = require('../fixtures/loading/probes.cjs');
const { drive } = require('../fixtures/loading/drive.cjs');

const { LIB: lib, MODE: mode, WIQA_ROOT: root, WIQA_DIR: dir } = process.env;
const fromCase = createRequire(path.join(process.cwd(), 'index.js')); // the version under test first, the repository's own for the rest
const need = (id) => { try { return fromCase(id); } catch { return require(id); } };
const wiqa = mode === 'off' ? null : require(root);
const quiet = (lines) => ({ warn: (line) => lines.push(String(line)), error: (line) => lines.push(String(line)) });
const options = (lines) => ({ mode, logger: quiet(lines) });

const PROBES_OF = {
  pg: ['pg pool', 'pg callback', 'pg client'], mysql2: ['mysql2 callback', 'mysql2 execute', 'mysql2 promise', 'mysql2 events'],
  mongodb: ['mongodb'], multer: ['multer'], ejs: ['ejs'], handlebars: ['handlebars'], pug: ['pug'], nunjucks: ['nunjucks'],
  lodash: ['lodash'], jsonwebtoken: ['jsonwebtoken'], 'js-yaml': ['js-yaml'], 'better-sqlite3': ['better-sqlite3'],
};

const read = (v) => { try { return fs.readFileSync(path.join(dir, 'files', v), 'utf8'); } catch (error) { return `error ${error.code}`; } };
const ATTACKS = { file: '../secret.txt', page: '<script>alert(1)</script>' };

/** Each framework: serve(front, lines) -> call(method, path, body) -> {status, body}, close(). */
const FRAMEWORKS = {
  async express(front, lines) {
    const express = need('express');
    const app = express();
    app.use(express.json());
    if (front) app.use(front.express(options(lines)));
    app.get('/file', (q, s) => s.json({ ok: read(q.query.v) }));
    app.get('/page', (q, s) => s.json({ ok: String(q.query.v).length }));
    app.post('/echo', (q, s) => s.json({ got: q.body }));
    const server = await new Promise((resolve) => { const s = app.listen(0, '127.0.0.1', () => resolve(s)); });
    return { port: server.address().port, close: () => server.close() };
  },
  async fastify(front, lines) {
    const app = need('fastify')({ logger: false });
    if (front) await app.register(front.fastify(options(lines)));
    app.get('/file', async (q) => ({ ok: read(q.query.v) }));
    app.get('/page', async (q) => ({ ok: String(q.query.v).length }));
    app.post('/echo', async (q) => ({ got: q.body }));
    await app.listen({ port: 0, host: '127.0.0.1' });
    return { port: app.server.address().port, close: () => app.close() };
  },
  async koa(front, lines) {
    const Koa = need('koa');
    const app = new Koa();
    app.silent = true;
    if (front) app.use(front.koa(options(lines)));
    app.use(async (ctx) => {
      if (ctx.path === '/file') ctx.body = { ok: read(ctx.query.v) };
      else if (ctx.path === '/page') ctx.body = { ok: String(ctx.query.v).length };
      else ctx.status = 404;
    });
    const server = await new Promise((resolve) => { const s = app.listen(0, '127.0.0.1', () => resolve(s)); });
    return { port: server.address().port, close: () => server.close() };
  },
  async hono(front, lines) {
    const { Hono } = need('hono');
    const { serve } = need('@hono/node-server');
    const app = new Hono();
    if (front) app.use(front.hono(options(lines)));
    app.get('/file', (c) => c.json({ ok: read(c.req.query('v')) }));
    app.get('/page', (c) => c.json({ ok: String(c.req.query('v')).length }));
    app.post('/echo', async (c) => c.json({ got: await c.req.json() }));
    const server = await new Promise((resolve) => { const s = serve({ fetch: app.fetch, port: 0, hostname: '127.0.0.1' }, () => resolve(s)); });
    return { port: server.address().port, close: () => server.close() };
  },
};

async function framework() {
  const lines = [];
  const app = await FRAMEWORKS[lib](wiqa, lines);
  const ask = async (route, init) => {
    const before = lines.length;
    const response = await fetch(`http://127.0.0.1:${app.port}${route}`, init);
    return { answer: { status: response.status, body: await response.text() }, warned: lines.length - before };
  };
  const results = {};
  for (const [name, attack] of Object.entries(ATTACKS)) {
    const safe = await ask(`/${name}?v=${name === 'file' ? 'alice.txt' : 'hello'}`);
    const bad = await ask(`/${name}?v=${encodeURIComponent(attack)}`);
    results[name] = { safe: safe.answer, safeWarned: safe.warned, attack: bad.answer, attackWarned: bad.warned };
  }
  if (lib !== 'koa') {
    const post = (body) => ask('/echo', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    const safe = await post({ a: 1, name: 'alice' });
    const bad = await post({ q: ATTACKS.page });
    results.echo = { safe: safe.answer, safeWarned: safe.warned, attack: bad.answer, attackWarned: bad.warned };
  }
  app.close();
  console.log(`RESULT ${JSON.stringify({ results, depths: {}, warnings: [] })}`);
  process.exit(0);
}

if (FRAMEWORKS[lib]) {
  framework().catch((error) => { console.error(error); process.exit(1); });
} else {
  const mods = probes.loadAll(need);
  drive({
    mods, h: probes.view(mods, true), onlyServers: true, only: PROBES_OF[lib],
    wrap: (handler, logger) => (wiqa ? wiqa.http(handler, { mode, logger }) : handler),
  });
}
