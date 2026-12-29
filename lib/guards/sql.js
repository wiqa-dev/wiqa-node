'use strict';
// SQL injection, judged where the statement is sent: user input that changes the statement's shape.
// Hooked: node:sqlite, better-sqlite3, sqlite3, pg (and everything on it: Knex, Sequelize, TypeORM,
// Drizzle, Kysely), mysql2 (same). Bound parameters never reach the statement text, so they never fire.
//
// Also judged here: second-order injection (text the app read back from its database earlier in the
// request, put into a statement by hand) and mass assignment (a privileged column written with the value
// the request sent for it). See ../stored.js and ../mass.js.
const { AsyncResource } = require('node:async_hooks');
const engine = require('../engine');
const { current } = require('../context');
const stored = require('../stored');
const mass = require('../mass');
const owner = require('../sql-owner');
const { load, patch, PATCHED } = require('./load');

const MAX_KNOWN = 2000;
const MAX_KNOWN_LENGTH = 10_000;
// dialect -> statements that passed: the app wrote this very text in a request that did not hold it. That is no proof that
// the user had no part in it (the app may have turned a text around), so it only excuses what is no attack by itself.
const known = new Map();

function remember(dialect, sql, inputs) {
  if (sql.length > MAX_KNOWN_LENGTH || inputs.overflow || inputs.unread) return;
  let passed = known.get(dialect);
  if (!passed) known.set(dialect, passed = new Set());
  passed.delete(sql);
  passed.add(sql);
  if (passed.size > MAX_KNOWN) passed.delete(passed.values().next().value);
}

function check(sql, dialect, params) {
  const inputs = current();
  if (!inputs || typeof sql !== 'string') return;
  if (!isJudged(inputs, dialect, sql)) judge(inputs, sql, dialect);
  if (params !== undefined) mass.raise(inputs, mass.checkSql(inputs, sql, params));
}

/** The very same statement again, with nothing more sent or read back since it passed in this request. */
function isJudged(inputs, dialect, sql) {
  const { strings } = inputs; // takes in what came late
  const last = inputs.judgedSql;
  return last !== undefined && last.sql === sql && last.dialect === dialect && last.strings === strings
    && last.count === strings.length && last.stored === (inputs.stored?.size || 0);
}

function judge(inputs, sql, dialect) {
  const { strings } = inputs;
  const now = { sql, dialect, strings, count: strings.length, stored: inputs.stored?.size || 0 };
  const passed = known.get(dialect)?.has(sql);
  // A user who types ' or "select" shares those with most statements. The same text already passed in a request without
  // them, so only a text that could be an attack by itself is looked for in it.
  const { finding, clean } = inputs.firstOf(() => (passed ? null : engine.checkSql(sql, inputs.strings, dialect)),
    () => (engine.mayBeRewritten(sql, () => inputs.essence())
      ? engine.checkRewritten(sql, inputs.strings, dialect, () => inputs.forms('sql', sql.length)) : null),
    () => stored.secondOrder(inputs, `${passed ? 'known' : 'new'} ${dialect} ${sql}`, (values) => (passed ? engine.checkRewritten : engine.checkSql)(sql, values, dialect)));
  if (clean) {
    remember(dialect, sql, inputs);
    inputs.judgedSql = now;
  } else if (finding) inputs.handle(finding);
}

const PREPARE = new Set(['prepare']);
const paramsOf = (args) => (Array.isArray(args[1]) || (args[1] && typeof args[1] === 'object' && typeof args[1] !== 'function')
  ? args[1] : args[0] && typeof args[0] === 'object' ? (args[0].values ?? args[0].bind) : undefined);

/** A prepared statement: writes are judged when it runs with its parameters, and its rows are kept. */
function watchPrepared(statement, sql, inputs, prepare) {
  if (!inputs || !statement || typeof statement !== 'object') return statement;
  watchKind(Object.getPrototypeOf(statement));
  prepared.set(statement, { sql, inputs, prepare });
  return statement;
}

const prepared = new WeakMap(); // statement -> what it asks, in which request
const kinds = new WeakSet();

/** The methods of all statements of one driver: wrapped once, they cost nothing at each prepare(). */
function watchKind(proto) {
  if (!proto || kinds.has(proto)) return;
  kinds.add(proto);
  for (const method of ['run', 'get', 'all', 'iterate']) {
    const original = proto[method];
    if (typeof original !== 'function') continue;
    const reads = method === 'get' || method === 'all';
    try {
      proto[method] = function judged(...args) {
        const its = prepared.get(this);
        if (!its) return original.apply(this, args);
        const { sql, inputs, prepare } = its;
        const params = args.length === 1 && args[0] && typeof args[0] === 'object' ? args[0] : args;
        owner.judgeNow(owner.plan(inputs, sql, params, 'sqlite'), (text, values) => prepare(text).all(...values));
        if (method === 'run') {
          mass.raise(inputs, mass.checkSql(inputs, sql, params === args ? args.filter((a) => typeof a !== 'function') : params));
        }
        const answer = original.apply(this, args);
        if (reads) stored.absorb(inputs, answer);
        return answer;
      };
    } catch { /* a frozen kind */ }
  }
}

/**
 * A driver calls back from its socket, or from whoever gave the connection back to the pool, and Node keeps the context of
 * that caller. The callback goes on in the request that gave it, so what it asks next is judged by that request's input.
 */
function bindLast(args) {
  const last = args.length - 1;
  if (last >= 0 && typeof args[last] === 'function') args[last] = AsyncResource.bind(args[last]);
}

/** Where a class gets the method from: wrapped there, the app still finds it in one place (mysql2's BasePool). */
function holderOf(proto, method) {
  let at = proto;
  while (at && !Object.hasOwn(at, method)) at = Object.getPrototypeOf(at);
  return at || proto;
}

/** Methods that only take a callback (a connection from a pool, a transaction step): it runs in the request that asked. */
function keepContext(proto, methods) {
  if (!proto) return;
  for (const method of methods) {
    patch(holderOf(proto, method), method, (original) => function bound(...args) {
      if (current()) bindLast(args);
      return original.apply(this, args);
    });
  }
}

const textOf = (arg) => (typeof arg === 'string' ? arg : arg && typeof arg === 'object' ? (arg.text ?? arg.sql) : undefined);

function guard(proto, methods, dialect, label, done) {
  if (!proto) return;
  let any = false;
  for (const method of methods) {
    any = patch(holderOf(proto, method), method, (original) => function guarded(...args) {
      const sql = textOf(args[0]);
      const inputs = current();
      if (PREPARE.has(method)) {
        check(sql, dialect);
        return watchPrepared(original.apply(this, args), sql, inputs, (text) => original.call(this, text));
      }
      const params = paramsOf(args) ?? [];
      check(sql, dialect, params);
      const asked = owner.plan(inputs, sql, params, dialect);
      if (asked && dialect === 'sqlite' && label !== 'sqlite3') {
        const prepare = this.prepare[PATCHED] || this.prepare;
        owner.judgeNow(asked, (text, values) => prepare.call(this, text).all(...values));
        return original.apply(this, args);
      }
      return stored.watchRead(inputs, args, (a) => {
        // a stream or a cursor hands its rows out as it reads them, and has to be returned at once
        const answers = typeof a[a.length - 1] === 'function' || (dialect === 'postgresql' && typeof args[0]?.submit !== 'function');
        if (!(asked || owner.isWaiting(this))) return original.apply(this, a);
        if (!answers && label === 'mysql2.Connection') return owner.runEvents(asked, this, a, original);
        if (!answers) return original.apply(this, a);
        return owner.runAfter(asked, this, a, original, label === 'sqlite3' ? this.all[PATCHED] || this.all : original, label.endsWith('Pool'));
      });
    }, { callback: label === 'sqlite3' || dialect !== 'sqlite',
      promise: dialect === 'postgresql' ? (args) => typeof args[0]?.submit !== 'function' : false }) || any;
  }
  if (any) done.push(label);
}

function install() {
  const done = [];
  const nodeSqlite = (() => { try { return process.getBuiltinModule('node:sqlite'); } catch { return null; } })();
  guard(nodeSqlite?.DatabaseSync?.prototype, ['exec', 'prepare'], 'sqlite', 'node:sqlite', done);
  guard(load('better-sqlite3')?.prototype, ['exec', 'prepare'], 'sqlite', 'better-sqlite3', done);
  const sqlite3 = load('sqlite3');
  guard(sqlite3?.Database?.prototype, ['run', 'get', 'all', 'each', 'exec', 'prepare'], 'sqlite', 'sqlite3', done);
  const pg = load('pg');
  guard(pg?.Client?.prototype, ['query'], 'postgresql', 'pg.Client', done);
  guard(pg?.Pool?.prototype, ['query'], 'postgresql', 'pg.Pool', done);
  keepContext(pg?.Pool?.prototype, ['connect']);
  keepContext(pg?.Client?.prototype, ['connect']);
  const mysql = load('mysql2');
  guard(mysql?.Connection?.prototype, ['query', 'execute'], 'mysql', 'mysql2.Connection', done);
  guard(mysql?.Pool?.prototype, ['query', 'execute'], 'mysql', 'mysql2.Pool', done);
  keepContext(mysql?.Pool?.prototype, ['getConnection']);
  keepContext(mysql?.Connection?.prototype, ['beginTransaction', 'commit', 'rollback', 'ping']);
  return done;
}

module.exports = { install, check };
