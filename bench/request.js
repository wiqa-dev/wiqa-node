'use strict';
// node bench/request.js <folder> off|monitor|block [inside|http|floor]
// node bench/request.js --compare [rounds] alternates baseline and working tree.
const path = require('node:path');
const fs = require('node:fs');
const { spawnSync } = require('node:child_process');
// A synchronous response exercises Wiqa's whole adapter without the HTTP stack or network.
class Response extends require('node:events').EventEmitter {
  constructor() { super(); this.statusCode = 200; this.headers = { 'content-type': 'application/json' }; }
  getHeaders() { return this.headers; }
  getHeader(name) { return this.headers[name]; }
  getHeaderNames() { return Object.keys(this.headers); }
  removeHeader(name) { delete this.headers[name]; }
  writeHead(status) { this.statusCode = status; this.headersSent = true; return this; }
  write() { return true; }
  end() { if (!this.headersSent) this.writeHead(this.statusCode); this.writableEnded = true; this.emit('finish'); return this; }
}
if (process.argv[2] === '--compare' || process.argv[2] === '--floor-compare') {
  const floor = process.argv[2] === '--floor-compare';
  const output = path.resolve(process.argv[4] || path.join(__dirname, floor ? 'floors.jsonl' : 'results.jsonl'));
  fs.writeFileSync(output, '');
  for (let round = 0; round < Number(process.argv[3] || 6); round++) {
    for (const mode of floor ? ['monitor'] : ['off', 'monitor', 'block']) {
      for (const version of round % 2 ? ['after', 'before'] : ['before', 'after']) {
        const folder = version === 'before' ? path.resolve(process.env.BENCH_BASELINE || path.join(__dirname, 'baseline')) : path.join(__dirname, '..');
        const kind = floor ? 'floor' : process.env.BENCH_ONLY;
        const child = spawnSync(process.execPath, [__filename, folder, mode, ...(kind ? [kind] : [])], { encoding: 'utf8' });
        if (child.status) throw Error(child.stderr);
        for (const line of child.stdout.trim().split('\n')) {
          const row = { round, version, ...JSON.parse(line) };
          fs.appendFileSync(output, `${JSON.stringify(row)}\n`);
          console.log(JSON.stringify(row));
        }
      }
    }
  }
} else {
  main().catch((error) => { console.error(error); process.exitCode = 1; });
}
async function main() {
  const folder = path.resolve(process.argv[2] || '.');
  const mode = process.argv[3] || 'monitor';
  const only = process.argv[4];
  const wiqa = require(folder);
  wiqa.installGuards(); // off skips middleware, with the same global hooks as the supplied benchmark
  const http = require('node:http');
  const express = require('express');
  const { Engine } = require(path.join(folder, 'lib/core'));
  const context = require(path.join(folder, 'lib/context'));
  const engine = require(path.join(folder, 'lib/engine'));
  const shared = require(path.join(folder, 'lib/adapters/shared'));
  const logger = { warn() {}, error() {} };
  const app = express();
  app.use(express.json());
  app.use(express.urlencoded({ extended: true }));
  const middleware = mode === 'off' ? null : wiqa.express({ mode, logger });
  let active = Boolean(middleware);
  if (middleware) app.use((req, res, next) => active ? middleware(req, res, next) : next());
  const { DatabaseSync } = require('node:sqlite');
  const db = new DatabaseSync(':memory:');
  function databases() {
    for (let i = 0; i < 5; i++) db.prepare("SELECT 'hello' AS name").get();
  }
  app.use((req, res) => {
    if (req.path === '/db') databases();
    res.json({ ok: 1 });
  });
  const json = (size) => JSON.stringify({ note: 'hello world '.repeat(Math.ceil(size / 12)).slice(0, size - 11) });
  const cases = [
    ['get', '/?q=hello&page=2', null, null],
    ['json200', '/', json(200), 'application/json'],
    ['json10k', '/', json(10240), 'application/json'],
    ['form', '/', 'name=hello&email=a%40b.co&note=hello+world', 'application/x-www-form-urlencoded'],
    ['db5', '/db?q=hello&page=2', null, null],
  ].filter(([name]) => !process.env.BENCH_CASE || process.env.BENCH_CASE === name);
  const headers = { host: 'localhost', 'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)', cookie: 'sid=abcdef123456', accept: 'text/html' };
  function measure(name, fn, n = 20000, transport = 'inside', control) {
    for (let i = 0; i < n; i++) fn();
    if (control) for (let i = 0; i < n; i++) control();
    const samples = [];
    const offSamples = [];
    const batch = (call) => {
      const start = process.hrtime.bigint();
      for (let i = 0; i < n; i++) call();
      return Number(process.hrtime.bigint() - start) / n / 1000;
    };
    for (let k = 0; k < 7; k++) {
      if (control && k % 2 === 0) offSamples.push(batch(control));
      samples.push(batch(fn));
      if (control && k % 2 === 1) offSamples.push(batch(control));
    }
    console.log(JSON.stringify({ mode, transport, name, us: Math.min(...samples), samples,
      ...(control ? { offUs: Math.min(...offSamples), offSamples } : {}) }));
  }
  if (only === 'floor') {
    const facts = { headers, path: '/', queryPairs: [['q', 'hello']] };
    const inputs = context.collect(facts);
    measure('loop', () => {}, 100000);
    const readContext = () => context.current();
    measure('context', () => context.run(inputs, readContext), 100000);
    measure('engine-call', () => engine.xssRisk('hello'), 100000);
    measure('collect-headers', () => context.collect({ headers }), 20000);
    measure('collect-empty', () => context.collect({}), 20000);
    measure('split-url', () => shared.splitUrl('/?q=hello&page=2'), 100000);
    measure('reference', () => Engine.newReference(), 100000);
    return;
  }
  if (only !== 'http') {
    const e = mode === 'off' ? null : new Engine({ mode, logger });
    for (const [name, url, body, type] of cases) {
      const { path: pathname, queryPairs } = shared.splitUrl(url);
      const facts = { path: pathname, queryPairs, query: Object.fromEntries(queryPairs),
        body: type === 'application/json' ? JSON.parse(body) : type ? Object.fromEntries(new URLSearchParams(body)) : undefined,
        headers: { ...headers, ...(type ? { 'content-type': type } : {}) }, peer: '127.0.0.1', method: body ? 'POST' : 'GET' };
      const act = () => { if (name === 'db5') databases(); };
      if (process.env.BENCH_LAYER !== 'middleware') measure(name, () => {
        const state = e && e.begin(facts);
        if (state) {
          context.run(state.inputs, act);
          e.checkSettings({ 'content-type': 'application/json' }, state.https, state.path);
          state.finish(200);
        } else act();
      }, Number(process.env.BENCH_N || 5000), 'inside', e ? act : null);
      const handle = (enabled) => {
        const req = { ...facts, url, originalUrl: url, socket: { remoteAddress: '127.0.0.1' }, emit() {} };
        const res = new Response();
        const next = () => { if (name === 'db5') databases(); res.end('{"ok":1}'); };
        if (enabled) middleware(req, res, next); else next();
      };
      if (process.env.BENCH_LAYER !== 'core') measure(name, () => handle(Boolean(middleware)),
        Number(process.env.BENCH_N || 5000), 'middleware', middleware ? () => handle(false) : null);
    }
  }
  if (only === 'inside') return;
  const server = app.listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  try {
    for (const [name, url, body, type] of cases) {
      const opts = { port: server.address().port, agent, path: url, method: body ? 'POST' : 'GET', headers: { ...headers,
        ...(type ? { 'content-type': type, 'content-length': Buffer.byteLength(body) } : {}) } };
      const one = () => new Promise((resolve, reject) => {
        const req = http.request(opts, (res) => {
          res.resume();
          res.on('end', () => res.statusCode === 200 ? resolve() : reject(Error(String(res.statusCode))));
        });
        req.on('error', reject);
        req.end(body);
      });
      for (let i = 0; i < 1000; i++) await one();
      const samples = [];
      const offSamples = [];
      const batch = async (enabled) => {
        active = enabled;
        const start = process.hrtime.bigint();
        for (let i = 0; i < 1000; i++) await one();
        return Number(process.hrtime.bigint() - start) / 1000 / 1000;
      };
      if (middleware) await batch(false);
      for (let k = 0; k < 5; k++) {
        if (middleware && k % 2 === 0) offSamples.push(await batch(false));
        samples.push(await batch(Boolean(middleware)));
        if (middleware && k % 2 === 1) offSamples.push(await batch(false));
      }
      console.log(JSON.stringify({ mode, transport: 'http', name, us: Math.min(...samples), samples,
        ...(middleware ? { offUs: Math.min(...offSamples), offSamples } : {}) }));
    }
  } finally { agent.destroy(); await new Promise((resolve) => server.close(resolve)); db.close(); }
}

