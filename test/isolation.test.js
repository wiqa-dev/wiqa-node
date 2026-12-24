'use strict';
// Hundreds of requests at once: each is judged by what it sent and nothing else. An attacker is refused at the call, a
// request that sends nothing wrong never is, however many hops (timers, callbacks, streams, events, pools) the work took.
// A request that sends "../secret.txt" must not make another one's honest read of secret.txt fail, and the other way
// round. Pools need servers: WIQA_DATABASES=1.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { EventEmitter } = require('node:events');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { Readable, Transform } = require('node:stream');
const zlib = require('node:zlib');
const express = require('express');
const wiqa = require('..');

const skip = !process.env.WIQA_DATABASES && 'needs database servers';
const PG = { host: '127.0.0.1', user: 'wiqa', password: 'wiqa', database: 'wiqa', port: 5432 };
const MY = { host: '127.0.0.1', user: 'root', password: 'wiqa', database: 'wiqa', port: 3306, allowPublicKeyRetrieval: true };

const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'wiqa-isolation-'));
const FILES = path.join(folder, 'files');
fs.mkdirSync(FILES);
fs.writeFileSync(path.join(FILES, 'alice.txt'), 'alice file');
fs.writeFileSync(path.join(FILES, 'secret.txt'), 'the app reads this one itself');
fs.writeFileSync(path.join(folder, 'secret.txt'), 'outside the folder');
test.after(() => fs.rmSync(folder, { recursive: true, force: true }));

// what a request sends: an attack, a harmless value, or nothing (the app's own constant that looks like the attack)
const ATTACK_FILE = '../secret.txt';
const ATTACK_SQL = "alice' OR a = 'bob";
const ROWS = "SELECT 'alice' AS a UNION ALL SELECT 'bob'";
// attack: text no other request sent; twin: the very text the app's own constant statement contains; constant: sends nothing
const KINDS = ['attack', 'twin', 'harmless', 'constant'];
const isAttack = (kind) => kind === 'attack' || kind === 'twin';

const readFile = (kind, v) => fs.readFileSync(path.join(FILES, kind === 'constant' ? 'secret.txt' : v), 'utf8');
const sqlOf = (kind, v) => `SELECT a FROM (${ROWS}) t WHERE a = ${kind === 'constant' ? "'alice' OR a = 'bob'" : `'${v}'`}`;
const later = (ms) => new Promise((resolve) => { setTimeout(resolve, ms); });
const jitter = () => Math.floor(Math.random() * 15);
/** Runs start(done) and answers with what it passes, or its error. */
const wait = (start) => new Promise((resolve, reject) => { start((error, answer) => (error ? reject(error) : resolve(answer))); });
const attempt = (fn) => (done) => { try { done(null, fn()); } catch (error) { done(error); } };

const keepAlive = new http.Agent({ keepAlive: true, maxSockets: 3 });
const port = () => servers.port;
const servers = { port: 0 };
const get = (url, options, onResponse) => wait((done) => { http.get(url, options, (res) => onResponse(res, done)).on('error', done); });

// every flow: a hop that leaves the request's own turn, then the call that is judged
const FLOWS = {
  timer: (kind, v) => later(jitter()).then(() => readFile(kind, v)),
  immediate: (kind, v) => wait((done) => setImmediate(attempt(() => readFile(kind, v)), done)),
  tick: (kind, v) => wait((done) => process.nextTick(() => attempt(() => readFile(kind, v))(done))),
  promises: async (kind, v) => { await Promise.all([later(jitter()), later(jitter())]); await null; return readFile(kind, v); },
  fsCallback: (kind, v) => wait((done) => fs.readFile(path.join(FILES, 'alice.txt'), () => attempt(() => readFile(kind, v))(done))),
  stream: (kind, v) => wait((done) => {
    const seen = [];
    Readable.from(['a', 'b', 'c']).pipe(new Transform({ transform(chunk, _e, next) { setTimeout(next, jitter(), null, chunk); } }))
      .on('data', (c) => seen.push(c)).on('end', () => attempt(() => readFile(kind, v))(done)).on('error', done);
  }),
  fileStream: (kind, v) => wait((done) => {
    fs.createReadStream(path.join(FILES, 'alice.txt')).on('data', () => {}).on('end', () => attempt(() => readFile(kind, v))(done)).on('error', done);
  }),
  emitter: (kind, v) => wait((done) => {
    const own = new EventEmitter();
    own.once('go', () => attempt(() => readFile(kind, v))(done));
    setTimeout(() => own.emit('go'), jitter());
  }),
  pbkdf2: (kind, v) => wait((done) => crypto.pbkdf2('x', 'y', 1, 8, 'sha1', () => attempt(() => readFile(kind, v))(done))),
  gzip: (kind, v) => wait((done) => zlib.gzip('x', () => attempt(() => readFile(kind, v))(done))),
  exec: (kind, v) => wait((done) => childProcess.execFile(process.execPath, ['-e', '0'], () => attempt(() => readFile(kind, v))(done))),
  fetch: async (kind, v) => { await (await fetch(`http://127.0.0.1:${port()}/ok`)).text(); return readFile(kind, v); },
  httpGet: (kind, v) => get(`http://127.0.0.1:${port()}/ok`, { agent: false }, (res, done) => { res.resume(); res.on('end', () => attempt(() => readFile(kind, v))(done)); }),
  // sockets are reused: the next request's response arrives on a socket another request opened
  keepAlive: (kind, v) => get(`http://127.0.0.1:${port()}/ok`, { agent: keepAlive }, (res, done) => { res.resume(); res.on('end', () => attempt(() => readFile(kind, v))(done)); }),
};

const HEAVY = new Set(['exec']);
const WIDTH = 150;

/** An app with every flow behind wiqa in block mode; findings are collected by the marker in the path. */
async function start(extra = {}) {
  const found = new Map();
  const app = express();
  app.get('/ok', (_q, s) => s.end('ok'));
  app.use(wiqa.express({ mode: 'block', logger: { warn() {}, error() {} }, onFinding: (finding, p) => found.set(p, finding.kind) }));
  app.get('/:flow/:marker', async (q, s) => {
    try { s.json({ ok: await { ...FLOWS, ...extra }[q.params.flow](q.query.kind, q.query.v) }); } catch (error) { s.status(500).json({ error: error.name }); }
  });
  const server = app.listen(0, '127.0.0.1');
  await new Promise((resolve) => { server.on('listening', resolve); });
  servers.port = server.address().port;
  return { found, close: () => { keepAlive.destroy(); server.closeAllConnections(); server.close(); } };
}

const POOL_FLOWS = /^(pg|mysql)/;
const valueOf = (flow, kind, marker) => {
  if (kind === 'constant') return '';
  const pools = POOL_FLOWS.test(flow);
  if (kind === 'harmless') return pools ? 'alice' : 'alice.txt';
  return pools ? (kind === 'twin' ? ATTACK_SQL : `alice' OR '${marker}'='${marker}`) : ATTACK_FILE;
};

/** Sends every request at once, shuffled; returns {marker: {kind, flow, status, body}}. */
async function storm(flows, perKind, kindsOf = KINDS) {
  const jobs = [];
  for (const flow of flows) {
    const n = HEAVY.has(flow) ? Math.ceil(perKind / 3) : perKind;
    for (const kind of kindsOf) for (let i = 0; i < n; i += 1) {
      const marker = `m${jobs.length}`;
      jobs.push({ flow, kind, marker, value: valueOf(flow, kind, marker) });
    }
  }
  jobs.sort(() => Math.random() - 0.5);
  // a few hundred at once: more would overflow the listen queue of the machine
  const queue = [...jobs];
  const worker = async () => {
    for (let job = queue.pop(); job; job = queue.pop()) {
      const response = await fetch(`http://127.0.0.1:${servers.port}/${job.flow}/${job.marker}?kind=${job.kind}&v=${encodeURIComponent(job.value)}`);
      job.status = response.status;
      job.body = await response.text();
    }
  };
  await Promise.all(Array.from({ length: WIDTH }, worker));
  return jobs;
}

function judge(jobs, found, expectedOf = (job) => (isAttack(job.kind) ? 403 : 200)) {
  const wrong = jobs.filter((job) => job.status !== expectedOf(job));
  assert.deepEqual(wrong.slice(0, 5).map((j) => `${j.flow} ${j.kind} -> ${j.status} ${j.body.slice(0, 60)}`), []);
  for (const job of jobs) {
    const reported = found.has(`/${job.flow}/${job.marker}`);
    if (job.kind !== 'twin') assert.equal(reported, isAttack(job.kind), `${job.flow} ${job.kind} ${job.marker}: finding on the wrong request`);
    if (!isAttack(job.kind)) assert.equal(job.body, JSON.stringify({ ok: job.kind === 'harmless' ? 'alice file' : 'the app reads this one itself' }));
  }
}

test('every hop: each request is judged by its own input, 40 of each kind per flow, all at once', async () => {
  const app = await start();
  try {
    const jobs = await storm(Object.keys(FLOWS), 40);
    assert.ok(jobs.length > 1000);
    judge(jobs, app.found);
  } finally { app.close(); }
});

test('the same, again and again: nothing is kept from one wave to the next', async () => {
  const app = await start();
  try {
    for (let wave = 0; wave < 3; wave += 1) {
      app.found.clear();
      judge(await storm(['timer', 'fsCallback', 'keepAlive', 'stream'], 25), app.found);
    }
  } finally { app.close(); }
});

test('a call made outside any request is never judged, while attacks are in flight', async () => {
  const app = await start();
  const outside = [];
  // started before any request: its own context is none
  const ticker = setInterval(() => {
    try { outside.push(fs.readFileSync(path.join(FILES, 'secret.txt'), 'utf8')); fs.readdirSync(path.join(FILES, '..')); } catch (error) { outside.push(error); }
  }, 2);
  try {
    judge(await storm(['timer', 'fsCallback', 'fetch'], 40), app.found);
  } finally { clearInterval(ticker); app.close(); }
  assert.ok(outside.length > 5);
  assert.deepEqual(outside.filter((r) => typeof r !== 'string'), []);
  // and a promise made at startup, resolved while a request is running, continues outside it
  const early = Promise.resolve();
  const answer = await early.then(() => fs.readFileSync(path.join(FILES, '..', 'secret.txt'), 'utf8'));
  assert.equal(answer, 'outside the folder');
});

test('after the answer: the app\'s own constants are not judged by what the last request sent', async () => {
  const { current } = require('../lib/context');
  const app = await start();
  try {
    const jobs = await storm(['timer'], 30, ['attack', 'constant']);
    judge(jobs, app.found);
    assert.equal(current(), null);
  } finally { app.close(); }
});

// a shared emitter runs its listeners in the context of the code that emits, which is not the request that listened
test('a listener on an emitter shared by all requests is still the request\'s own', { todo: 'node runs it in the emitter\'s context' }, async () => {
  const shared = new EventEmitter();
  const ticker = setInterval(() => shared.emit('tick'), 3);
  const app = await start({ shared: (kind, v) => wait((done) => shared.once('tick', () => attempt(() => readFile(kind, v))(done))) });
  try { judge(await storm(['shared'], 20, ['attack', 'harmless']), app.found); } finally { clearInterval(ticker); app.close(); }
});

// a timer or a worker that a request starts lives on in that request's context
test('work the app starts and answers later is not judged by what the starting request sent', { todo: 'it keeps the starting request\'s context' }, async () => {
  const late = [];
  const app = await start({
    // answers at once; the job that runs after reads the app's own file, which a request that sent "../secret.txt" must not matter to
    worker: () => { setTimeout(() => { try { late.push(readFile('constant')); } catch (error) { late.push(error.name); } }, 20); return 'started'; },
  });
  try {
    const jobs = await storm(['worker'], 10, ['attack']);
    await later(200);
    assert.equal(jobs.length, 10);
    assert.deepEqual(late.filter((r) => r !== 'the app reads this one itself'), []);
  } finally { app.close(); }
});

// connection pools: the callback of a queued query or connection runs when another request frees the connection
const POOLS = {
  async pgQuery(kind, v, { pg }) {
    const pool = pg.pool();
    const rows = (await wait((done) => pool.query('SELECT 1', done))).rows;
    return rows.length && plainRows((await wait((done) => pool.query(sqlOf(kind, v), done))).rows);
  },
  async pgConnect(kind, v, { pg }) {
    return wait((done) => pg.pool().connect((error, client, release) => {
      if (error) { done(error); return; }
      setTimeout(() => {
        try { client.query(sqlOf(kind, v), (e, r) => { release(); done(e, r && plainRows(r.rows)); }); } catch (e) { release(); done(e); }
      }, jitter());
    }));
  },
  async pgPromise(kind, v, { pg }) {
    const client = await pg.pool().connect();
    try { await later(jitter()); return plainRows((await client.query(sqlOf(kind, v))).rows); } finally { client.release(); }
  },
  async mysqlQuery(kind, v, { my }) {
    const pool = my.pool();
    await wait((done) => pool.query('SELECT 1', done));
    return plainRows(await wait((done) => pool.query(sqlOf(kind, v), done)));
  },
  async mysqlConnect(kind, v, { my }) {
    return wait((done) => my.pool().getConnection((error, connection) => {
      if (error) { done(error); return; }
      setTimeout(() => {
        try { connection.query(sqlOf(kind, v), (e, r) => { connection.release(); done(e, r && plainRows(r)); }); } catch (e) { connection.release(); done(e); }
      }, jitter());
    }));
  },
  async mysqlPromise(kind, v, { my }) {
    const connection = await my.promise().getConnection();
    try { await later(jitter()); return plainRows((await connection.query(sqlOf(kind, v)))[0]); } finally { connection.release(); }
  },
};
const plainRows = (rows) => JSON.parse(JSON.stringify(rows));

test('pools with two connections and 40 requests of each kind queueing for them', { skip }, async () => {
  const pg = new (require('pg').Pool)({ ...PG, max: 2 });
  const mysqlPool = require('mysql2').createPool({ ...MY, connectionLimit: 2 });
  const handles = { pg: { pool: () => pg }, my: { pool: () => mysqlPool, promise: () => mysqlPool.promise() } };
  const extra = Object.fromEntries(Object.entries(POOLS).map(([name, flow]) => [name, (kind, v) => flow(kind, v, handles)]));
  const app = await start(extra);
  try {
    // some work of each pool starts before the first request: connections that were opened by a request are covered below
    const jobs = await storm(Object.keys(POOLS), 40);
    const summary = {};
    for (const job of jobs) {
      const expected = isAttack(job.kind) ? 403 : 200;
      // a finding repeated word for word is logged once, so only an attack nobody else sent is counted
      const reported = job.kind === 'twin' || app.found.has(`/${job.flow}/${job.marker}`) === (job.kind === 'attack');
      if (job.kind === 'twin' && job.status === 200) continue; // the app sent this very statement by itself before: not the user's doing
      if (job.status !== expected || !reported) summary[`${job.flow} ${job.kind}`] = (summary[`${job.flow} ${job.kind}`] || 0) + 1;
    }
    assert.deepEqual(summary, {}, 'requests judged by another request\'s input (flow and kind: how many of 40)');
  } finally {
    app.close();
    await pg.end();
    await new Promise((resolve) => { mysqlPool.end(resolve); });
  }
});
