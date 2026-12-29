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
const { current, WiqaBlocked } = require('../context');
const stored = require('../stored');
const mass = require('../mass');
const owner = require('../sql-owner');
const { load, patch, PATCHED } = require('./load');

const MAX_KNOWN = 2000;
const MAX_KNOWN_LENGTH = 10_000;
// dialect -> statements that passed: the app wrote this very text in a request that did not hold it. That is no proof that
// the user had no part in it (the app may have turned a text around), so it only excuses what is no attack by itself.
// Each with isPlain(): one that passed and has no place for an attack is not looked at again.
const known = new Map();

function remember(dialect, sql, inputs) {
  if (sql.length > MAX_KNOWN_LENGTH || inputs.overflow || inputs.unread) return;
  let passed = known.get(dialect);
  if (!passed) known.set(dialect, passed = new Map());
  passed.delete(sql);
  passed.set(sql, engine.isPlain(sql));
  if (passed.size > MAX_KNOWN) passed.delete(passed.keys().next().value);
}

function check(sql, dialect, params) {
  const inputs = current();
  if (!inputs || typeof sql !== 'string') return;
  if (!isNothing(inputs, dialect, sql) && !isJudged(inputs, dialect, sql)) judge(inputs, sql, dialect);
  if (params !== undefined) mass.raise(inputs, mass.checkSql(inputs, sql, params));
}

/**
 * Can nothing that was sent or read back stand in this statement as an attack? Asked of one that passed before, where only
 * an attack by itself counts, and while nobody read the request: true is certain, and spares reading it.
 */
function isNothing(inputs, dialect, sql) {
  const plain = known.get(dialect)?.get(sql);
  if (plain === undefined) return false;
  inputs.readLate(); // a body that came late is taken in whatever is asked
  if (plain) return true;
  const sent = inputs.unreadEssence();
  if (sent === null) return false;
  const count = inputs.stored?.size || 0;
  const last = inputs.nothingTo;
  if (last !== undefined && last.sql === sql && last.count === count) return true;
  if (engine.mayBeRewritten(sql, () => sent) || engine.mayBeRewritten(sql, () => stored.essence(inputs))) return false;
  inputs.nothingTo = { sql, count };
  return true;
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
    () => stored.secondOrder(inputs, `${passed ? 'known' : 'new'} ${dialect} ${sql}`, (values) => {
      if (!passed) return engine.checkSql(sql, values, dialect);
      return engine.mayBeRewritten(sql, () => stored.essence(inputs)) ? engine.checkRewritten(sql, values, dialect) : null;
    }));
  if (clean) {
    remember(dialect, sql, inputs);
    inputs.judgedSql = now;
  } else if (finding) inputs.handle(finding);
}

const PREPARE = new Set(['prepare']);
const paramsOf = (args) => (Array.isArray(args[1]) || (args[1] && typeof args[1] === 'object' && typeof args[1] !== 'function')
  ? args[1] : args[0] && typeof args[0] === 'object' ? (args[0].values ?? args[0].bind) : undefined);

/** What a statement asks: {sql, inputs, prepare, all, db, bound} in a private field of the driver's own object. A WeakMap of them took a fifth of a request's time. */
class Prepared extends (function given(statement) { return statement; }) {
  #its;
  static set(statement, its) {
    if (!(#its in statement)) new Prepared(statement);
    statement.#its = its;
  }
  static get(statement) { return statement && typeof statement === 'object' && #its in statement ? statement.#its : undefined; }
}
const kinds = new WeakSet();
const RUNS = ['run', 'get', 'all', 'iterate', 'each'];

/**
 * A prepared statement: writes are judged when it runs with its parameters, and its rows are kept, by the request that runs it.
 * all: how a driver that answers later (sqlite3) is asked whose a record is, on the connection db. bound: the values given so far.
 */
function watchPrepared(statement, sql, inputs, prepare, all = null, db = null, bound = []) {
  if (!statement || typeof statement !== 'object') return statement;
  watchKind(Object.getPrototypeOf(statement), all);
  Prepared.set(statement, { sql, inputs, prepare, all, db, bound });
  // a tracer may have given this one methods of its own
  for (const method of RUNS) if (Object.hasOwn(statement, method)) watchMethod(statement, method);
  return statement;
}

/** The methods of all statements of one driver: wrapped once, they cost nothing at each prepare(). */
function watchKind(proto, all) {
  if (!proto || kinds.has(proto)) return;
  kinds.add(proto);
  for (const method of RUNS) watchMethod(proto, method);
  watchBind(proto);
  if (all) for (const method of FOLLOWS) waitWith(proto, method);
}

function watchMethod(holder, method) {
  const original = holder[method];
  if (typeof original !== 'function') return;
  try {
    holder[method] = function judged(...args) {
      const its = Prepared.get(this);
      const inputs = its && (current() || its.inputs); // where the context got lost, the request that made it
      if (!inputs) return original.apply(this, args);
      const { sql, prepare } = its;
      const bound = args.filter((a) => typeof a !== 'function');
      if (bound.length) its.bound = bound; // else it runs with those it has
      const params = valuesOf(its.bound);
      const asked = owner.plan(inputs, sql, params, 'sqlite');
      if (!its.all) owner.judgeNow(asked, (text, values) => prepare(text).all(...values));
      if (method === 'run') mass.raise(inputs, mass.checkSql(inputs, sql, params));
      const withCallback = bound.length < args.length; // sqlite3: rows go to it, the answer is the statement
      if (withCallback && method !== 'run') stored.watchCallbacks(inputs, args);
      if (its.all && (asked || owner.isWaiting(its.db))) return owner.runAfter(asked, this, answered(this, args), original, its.all, false, its.db);
      const answer = original.apply(this, args);
      if (method === 'iterate') return watchRows(inputs, answer);
      if (method !== 'run' && !withCallback) stored.absorb(inputs, answer);
      return answer;
    };
  } catch { /* a frozen kind */ }
}

/** sqlite3 without a callback tells an error by an event. A refusal nobody listens for must not end the process: the request gets its 403. */
const answered = (statement, args) => (typeof args.at(-1) === 'function' ? args : [...args, (error) => {
  if (error && !(error instanceof WiqaBlocked && !statement.listenerCount('error'))) statement.emit('error', error);
}]);

const valuesOf = (bound) => (bound.length === 1 && bound[0] && typeof bound[0] === 'object' ? bound[0] : bound);

/** Values given before the statement runs: prepare(sql).bind(2).get(). */
function watchBind(proto) {
  const original = proto.bind;
  if (typeof original !== 'function') return;
  try {
    proto.bind = function bind(...args) {
      const its = Prepared.get(this);
      const bound = args.filter((a) => typeof a !== 'function');
      if (its && bound.length) its.bound = bound;
      return original.apply(this, args);
    };
  } catch { /* a frozen kind */ }
}

/** What an app calls behind a run() without waiting for it: finalize() before the statement ran would leave nothing to run. */
const FOLLOWS = ['bind', 'reset', 'finalize'];

function waitWith(proto, method) {
  const original = proto[method];
  if (typeof original !== 'function') return;
  try {
    proto[method] = function inTurn(...args) {
      const db = Prepared.get(this)?.db;
      if (!db || !owner.isWaiting(db)) return original.apply(this, args);
      owner.runAfter(null, this, answered(this, args), original, original, false, db);
      return method === 'finalize' ? db : this; // as sqlite3 answers
    };
  } catch { /* a frozen kind */ }
}

/** Rows handed out one by one are kept as they go. */
function watchRows(inputs, rows) {
  const next = rows?.next;
  if (typeof next !== 'function') return rows;
  try {
    rows.next = function readNext(...args) {
      const step = next.apply(this, args);
      if (step && !step.done) stored.absorb(inputs, step.value);
      return step;
    };
  } catch { /* a frozen iterator: its rows are not kept */ }
  return rows;
}

/**
 * A driver calls back from its socket, or from whoever gave the connection back to the pool, and Node keeps the context of
 * that caller. The callback goes on in the request that gave it, so what it asks next is judged by that request's input.
 */
function bindLast(args) {
  const last = args.length - 1;
  if (last < 0 || typeof args[last] !== 'function') return;
  const callback = args[last];
  const asked = new AsyncResource('wiqa'); // AsyncResource.bind() takes ten times as long: it dresses the function up too
  args[last] = function inItsRequest(...given) { return asked.runInAsyncScope(callback, this, ...given); };
}

/** mysql2's connection.prepare(): the text is judged then, and what the statement writes and reads when it is executed. */
function guardMysqlPrepare(proto) {
  if (!proto) return;
  patch(holderOf(proto, 'prepare'), 'prepare', (original) => function guarded(...args) {
    if (current()) check(textOf(args[0]), 'mysql');
    const last = args.length - 1;
    const callback = args[last];
    if (last > 0 && typeof callback === 'function') {
      args[last] = function prepared(error, statement, ...rest) {
        if (statement) guardMysqlStatement(Object.getPrototypeOf(statement));
        return callback.call(this, error, statement, ...rest);
      };
    }
    if (current()) bindLast(args);
    return original.apply(this, args);
  }, { callback: true });
}

function guardMysqlStatement(proto) {
  if (typeof proto?.execute !== 'function') return;
  patch(proto, 'execute', (original) => function guarded(...args) {
    const inputs = current();
    const params = typeof args[0] === 'function' ? [] : args[0] ?? [];
    if (inputs) check(this.query, 'mysql', params);
    const statement = this;
    const asked = owner.plan(inputs, this.query, params, 'mysql');
    const connection = this._connection;
    return stored.watchRead(inputs, args, (a) => {
      if (!connection || !(asked || owner.isWaiting(connection))) return original.apply(this, a);
      const ask = connection.query[PATCHED] || connection.query;
      const question = (...one) => ask.apply(connection, one);
      if (typeof a.at(-1) === 'function') return owner.runAfter(asked, this, a, original, question, false, connection);
      // the driver's own command object at once: it is made on a connection that holds it back
      return owner.runEvents(asked, connection, a, function made(...given) {
        return original.apply(Object.create(statement, { _connection: { value: this } }), given);
      }, question);
    }, true);
  }, { callback: true });
  if (typeof proto.close !== 'function') return;
  patch(proto, 'close', (original) => function guarded(...args) {
    if (!this._connection || !owner.isWaiting(this._connection)) return original.apply(this, args);
    owner.runAfter(null, this, [...args, () => {}], original, original, false, this._connection); // not before the statement ran
    return undefined;
  });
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
        const all = label === 'sqlite3' ? this.all[PATCHED] || this.all : null;
        return watchPrepared(original.apply(this, args), sql, inputs, (text) => original.call(this, text), all && ((...asked) => all.apply(this, asked)),
          this, label === 'sqlite3' ? args.slice(1).filter((a) => typeof a !== 'function') : []);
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
      }, dialect === 'mysql');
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
  guardMysqlPrepare(mysql?.Connection?.prototype);
  keepContext(mysql?.Pool?.prototype, ['getConnection']);
  keepContext(mysql?.Connection?.prototype, ['beginTransaction', 'commit', 'rollback', 'ping']);
  return done;
}

module.exports = { install, check };
