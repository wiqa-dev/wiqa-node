'use strict';
// What each hooked library does during a request, written once for CommonJS and ESM children (loading.test.js).
// act(h, v, ctx): v is the user's text. SAFE never changes a statement, a command or a path.
const path = require('node:path');
const http = require('node:http');

const SAFE = 'alice';
const PG = { host: '127.0.0.1', user: 'wiqa', password: 'wiqa', database: 'wiqa', port: 5432 };
const MY = { host: '127.0.0.1', user: 'root', password: 'wiqa', database: 'wiqa', port: 3306, allowPublicKeyRetrieval: true };
const MONGO = 'mongodb://127.0.0.1:27017/wiqa';
const PNG = Buffer.concat([Buffer.from('\x89PNG\r\n\x1a\n', 'latin1'), Buffer.alloc(2000, 7)]);

// how each thing the probes use is found in the libraries (mods), so one list serves both module systems
const FIELDS = {
  execSync: (m) => m.cp.execSync, readFileSync: (m) => m.fs.readFileSync, runInNewContext: (m) => m.vm.runInNewContext,
  DatabaseSync: (m) => m.sqlite.DatabaseSync, fetch: () => globalThis.fetch, http: (m) => m.http,
  ejsRender: (m) => m.ejs.render, hbCompile: (m) => m.handlebars.compile, njRenderString: (m) => m.nunjucks.renderString,
  pugRender: (m) => m.pug.render, lodashTemplate: (m) => m.lodash.template,
  jwtSign: (m) => m.jsonwebtoken.sign, jwtVerify: (m) => m.jsonwebtoken.verify, jose: (m) => m.jose,
  PgPool: (m) => m.pg.Pool, PgClient: (m) => m.pg.Client, mysqlPool: (m) => m.mysql2.createPool,
  BetterSqlite: (m) => m['better-sqlite3'], yaml: (m) => m['js-yaml'],
  mysqlPromisePool: (m) => m.mysql2promise.createPool, MongoClient: (m) => m.mongodb.MongoClient, multer: (m) => m.multer,
};

/** The library functions as the app holds them: read at the call (lazy), or taken once when the app started. */
function view(mods, lazy) {
  const h = {};
  for (const [name, find] of Object.entries(FIELDS)) {
    if (lazy) Object.defineProperty(h, name, { get: () => find(mods), enumerable: true, configurable: true });
    else h[name] = find(mods);
  }
  return h;
}

const MODULES = {
  cp: 'node:child_process', fs: 'node:fs', vm: 'node:vm', sqlite: 'node:sqlite', http: 'node:http', ejs: 'ejs',
  handlebars: 'handlebars', nunjucks: 'nunjucks', pug: 'pug', lodash: 'lodash', jsonwebtoken: 'jsonwebtoken', jose: 'jose',
  pg: 'pg', mysql2: 'mysql2', mysql2promise: 'mysql2/promise', mongodb: 'mongodb', multer: 'multer',
};
// not dev dependencies: the version matrix (test/versions) installs them; without them their probes are left out
const OPTIONAL = { 'better-sqlite3': 'better-sqlite3', 'js-yaml': 'js-yaml' };
const tryLoad = (req, id) => { try { return req(id); } catch { return undefined; } };
const loadAll = (req) => ({
  ...Object.fromEntries(Object.entries(MODULES).map(([name, id]) => [name, req(id)])),
  ...Object.fromEntries(Object.entries(OPTIONAL).map(([name, id]) => [name, tryLoad(req, id)]).filter(([, found]) => found)),
});

const wait = (start) => new Promise((resolve, reject) => { start((error, answer) => (error ? reject(error) : resolve(answer))); });
const plain = (rows) => JSON.parse(JSON.stringify(rows));
const hostOf = (v, ctx) => (v === SAFE ? '127.0.0.1' : v);
const sqlOf = (v) => `SELECT a FROM (SELECT 'alice' AS a UNION ALL SELECT 'bob') t WHERE a = '${v}'`;
const getText = (h, url) => wait((done) => {
  h.http.get(url, { agent: false }, (res) => { const parts = []; res.on('data', (c) => parts.push(c)); res.on('end', () => done(null, `${res.statusCode} ${Buffer.concat(parts)}`)); }).on('error', done);
});
const template = (attack) => ({ attack });

const PROBES = {
  sqlite: {
    attack: "x' OR '1'='1",
    act: (h, v) => {
      const db = new h.DatabaseSync(':memory:');
      db.exec("create table t (a); insert into t values ('alice'), ('bob')");
      return plain(db.prepare(`select a from t where a = '${v}'`).all().map((r) => ({ ...r })));
    },
  },
  command: { attack: '&& echo hi', act: (h, v) => String(h.execSync(`"${process.execPath}" -e "console.log(1)" ${v}`)).trim() },
  file: {
    attack: '../secret.txt',
    act: (h, v, ctx) => { try { return h.readFileSync(path.join(ctx.dir, 'files', v), 'utf8'); } catch (error) { return `error ${error.code}`; } },
  },
  fetch: {
    attack: '127.0.0.1',
    act: async (h, v, ctx) => { const r = await h.fetch(`http://${hostOf(v)}:${ctx.port}/ok`); return `${r.status} ${await r.text()}`; },
  },
  'http.get': { attack: '127.0.0.1', act: (h, v, ctx) => getText(h, `http://${hostOf(v)}:${ctx.port}/ok`) },
  vm: { attack: '(1+1+1+1)', act: (h, v) => h.runInNewContext(v === SAFE ? '1+1' : v) },
  ejs: { ...template('<%= 7*7 %>'), act: (h, v) => h.ejsRender(`Hi ${v}`, {}) },
  handlebars: { ...template('{{#with "s" as |x|}}{{x}}{{/with}}'), act: (h, v) => h.hbCompile(`Hi ${v}`)({}) },
  nunjucks: { ...template('{{ 7*7 }}'), act: (h, v) => h.njRenderString(`Hi ${v}`, {}) },
  pug: { ...template('#{7*7}'), act: (h, v) => h.pugRender(`| Hi ${v}`) },
  lodash: { ...template('${ 7*7 }'), act: (h, v) => h.lodashTemplate(`Hi ${v}`)({}) },
  jsonwebtoken: {
    act: (h, v) => {
      const secret = 'a-long-secret-that-is-more-than-32-bytes!';
      const token = h.jwtSign({ who: v }, secret);
      return h.jwtVerify(token, secret, { algorithms: ['HS256'] }).who;
    },
  },
  jose: {
    act: async (h, v) => {
      const key = new TextEncoder().encode('a-long-secret-that-is-more-than-32-bytes!');
      const token = await new h.jose.SignJWT({ who: v }).setProtectedHeader({ alg: 'HS256' }).sign(key);
      return (await h.jose.jwtVerify(token, key)).payload.who;
    },
  },
  multer: {
    attack: Buffer.from('<html><script>x</script>'),
    request: (port, v) => ({ method: 'POST', body: v === SAFE ? PNG : v, multipart: true }),
    act: (h, v, ctx, req, res) => wait((done) => {
      h.multer({ storage: h.multer.memoryStorage() }).single('file')(req, res, (error) => done(error, req.file && { name: req.file.originalname, size: req.file.size }));
    }),
  },
  'pg pool': { servers: true, attack: "x' OR '1'='1", act: async (h, v, ctx) => plain((await ctx.pg(h).query(sqlOf(v))).rows) },
  'pg callback': { servers: true, attack: "x' OR '1'='1", act: async (h, v, ctx) => plain((await wait((done) => ctx.pg(h).query(sqlOf(v), done))).rows) },
  'pg client': {
    servers: true, attack: "x' OR '1'='1",
    act: async (h, v, ctx) => plain((await (await ctx.pgClient(h)).query({ text: sqlOf(v) })).rows),
  },
  'mysql2 callback': { servers: true, attack: "x' OR '1'='1", act: async (h, v, ctx) => plain(await wait((done) => ctx.my(h).query(sqlOf(v), done))) },
  'mysql2 execute': { servers: true, attack: "x' OR '1'='1", act: async (h, v, ctx) => plain(await wait((done) => ctx.my(h).execute(sqlOf(v), [], done))) },
  'mysql2 promise': { servers: true, attack: "x' OR '1'='1", act: async (h, v, ctx) => plain((await ctx.myPromise(h).query(sqlOf(v)))[0]) },
  'mysql2 events': {
    // the query object is an event emitter, and its then() throws: nothing may touch it
    servers: true, attack: "x' OR '1'='1",
    act: (h, v, ctx) => new Promise((resolve, reject) => {
      const rows = [];
      ctx.my(h).query(sqlOf(v)).on('error', reject).on('result', (row) => rows.push(plain(row))).on('end', () => resolve(rows));
    }),
  },
  'better-sqlite3': {
    needs: 'better-sqlite3', attack: "x' OR '1'='1",
    act: (h, v) => {
      const db = new h.BetterSqlite(':memory:');
      db.exec("create table t (a); insert into t values ('alice'), ('bob')");
      return plain(db.prepare(`select a from t where a = '${v}'`).all());
    },
  },
  'js-yaml': {
    // a document that builds a function: js-yaml 3 does it by default, 4 does not
    needs: 'js-yaml', attack: "!!js/function 'function () { return 1; }'",
    act: (h, v) => typeof h.yaml.load(v === SAFE ? 'a: 1' : v),
  },
  mongodb: {
    servers: true, attack: '{"$ne":null}',
    act: async (h, v, ctx) => plain(await (await ctx.mongo(h)).findOne({ name: v === SAFE ? v : JSON.parse(v) }, { projection: { _id: 0 } })),
  },
};

/** What a child process keeps open while it answers: one connection of each kind. */
function connections() {
  const open = {};
  const ctx = {
    pg: (h) => (open.pg ??= new h.PgPool(PG)),
    pgClient: async (h) => { if (!open.pgClient) { open.pgClient = new h.PgClient(PG); await open.pgClient.connect(); } return open.pgClient; },
    my: (h) => (open.my ??= h.mysqlPool(MY)),
    myPromise: (h) => (open.myPromise ??= h.mysqlPromisePool(MY)),
    mongo: async (h) => {
      if (!open.mongo) {
        open.client = await new h.MongoClient(MONGO).connect();
        open.mongo = open.client.db().collection('agent_node_loading');
        await open.mongo.deleteMany({});
        await open.mongo.insertMany([{ name: 'zed' }, { name: 'alice' }]);
      }
      return open.mongo;
    },
  };
  ctx.close = async () => {
    await Promise.allSettled([open.pg?.end(), open.pgClient?.end(), open.myPromise?.end(), open.client?.close()]);
    try { open.my?.end(); } catch { /* closing */ }
  };
  return ctx;
}

/** Tells a plain GET from a probe's own request. */
function send(port, name, v) {
  const probe = PROBES[name];
  const custom = probe.request ? probe.request(port, v) : null;
  const boundary = 'xx7391';
  const body = custom?.multipart
    ? Buffer.concat([Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="a.png"\r\nContent-Type: image/png\r\n\r\n`), Buffer.from(custom.body), Buffer.from(`\r\n--${boundary}--\r\n`)])
    : null;
  const headers = custom?.multipart ? { 'content-type': `multipart/form-data; boundary=${boundary}`, 'content-length': body.length } : {};
  return new Promise((resolve, reject) => {
    const req = http.request({ port, path: `/${encodeURIComponent(name)}?v=${encodeURIComponent(String(v))}`, method: custom?.method || 'GET', headers }, (res) => {
      const parts = [];
      res.on('data', (c) => parts.push(c));
      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(parts).toString() }));
    });
    req.on('error', reject);
    req.end(body);
  });
}

/** How many wrappers sit on top of each other on a function: more than one is a hook applied twice. */
function depth(fn) {
  const PATCHED = Symbol.for('wiqa.patched');
  let n = 0;
  for (let f = fn; typeof f === 'function' && f[PATCHED]; f = f[PATCHED]) n += 1;
  return n;
}

function chains(mods) {
  const found = {
    execSync: mods.cp.execSync, exec: mods.cp.exec, spawn: mods.cp.spawn, readFileSync: mods.fs.readFileSync, 'fs.promises.readFile': mods.fs.promises.readFile,
    runInNewContext: mods.vm.runInNewContext, 'sqlite.exec': mods.sqlite.DatabaseSync.prototype.exec, 'ejs.compile': mods.ejs.compile,
    'handlebars.compile': mods.handlebars.compile, 'nunjucks.renderString': mods.nunjucks.Environment.prototype.renderString,
    'pug.compile': mods.pug.compile, 'lodash.template': mods.lodash.template, 'jwt.sign': mods.jsonwebtoken.sign, fetch: globalThis.fetch,
    'net.connect': require('node:net').Socket.prototype.connect,
  };
  if (mods.pg) Object.assign(found, { 'pg.Client.query': mods.pg.Client.prototype.query, 'pg.Pool.query': mods.pg.Pool.prototype.query });
  if (mods.mysql2) Object.assign(found, { 'mysql2.Connection.query': mods.mysql2.Connection.prototype.query, 'mysql2.Pool.query': mods.mysql2.Pool.prototype.query });
  if (mods.mongodb) found['mongodb.findOne'] = mods.mongodb.Collection.prototype.findOne;
  return Object.fromEntries(Object.entries(found).map(([name, fn]) => [name, depth(fn)]));
}

module.exports = { PROBES, SAFE, view, loadAll, connections, send, chains, wait };
