'use strict';
// One small, deliberately vulnerable app, written once and mounted on every framework by the tests.
// Each route builds a query, command, path or URL from user input the unsafe way, so the hooks must
// catch it. Nothing here runs anything harmful: blocked calls never run, and the allowed command is
// `node -e 0`.
const wiqa = require('..'); // first, as the README says
const { DatabaseSync } = require('node:sqlite');
const { execSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const FILES = path.join(__dirname, 'fixtures', 'files');

const db = new DatabaseSync(':memory:');
db.exec("CREATE TABLE users (name TEXT); INSERT INTO users VALUES ('ali'), ('عبد الله');");

class Users { // stands in for a MongoDB collection (no server needed); patched like the real one
  constructor() { this.collectionName = 'users'; }
  async findOne(filter) { return filter.username === 'ali' && filter.password === 'pw' ? { username: 'ali' } : null; }
  async find(filter) { return [filter]; }
}
wiqa.patchCollectionClass(Users);
const users = new Users();

const state = { port: 0 };

const routes = {
  'GET /health': () => 'ok',
  'GET /search': (q) => db.prepare(`SELECT name FROM users WHERE name = '${q.name}'`).all().map((r) => r.name),
  'GET /safe': (q) => db.prepare('SELECT name FROM users WHERE name = ?').all(q.name ?? '').map((r) => r.name),
  'GET /caught': (q) => {
    try { db.prepare(`SELECT name FROM users WHERE name = '${q.name}'`).all(); } catch { /* the app swallows it */ }
    return 'fine';
  },
  'GET /ping': (q) => { execSync(`"${process.execPath}" -e 0 ${q.host}`); return 'pinged'; },
  'GET /file': (q) => fs.readFileSync(path.join(FILES, q.name), 'utf8').trim(),
  'GET /fetch': async (q) => (await fetch(q.url)).status,
  'GET /internal': async () => (await fetch(`http://127.0.0.1:${state.port}/health`)).status,
  'POST /login': async (_q, body) => Boolean(await users.findOne({ username: body.username, password: body.password })),
};

/** Run a route; returns the value to send as {ok: value}. Errors propagate to the framework. */
async function handle(method, pathname, query, body) {
  const route = routes[`${method} ${pathname}`];
  if (!route) return undefined;
  return route(query || {}, body || {});
}

module.exports = { routes, handle, state, db };
