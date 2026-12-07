'use strict';
// SQL injection, judged where the statement is sent: user input that changes the statement's shape.
// Hooked: node:sqlite, better-sqlite3, sqlite3, pg (and everything on it: Knex, Sequelize, TypeORM,
// Drizzle, Kysely), mysql2 (same). Bound parameters never reach the statement text, so they never fire.
const engine = require('../engine');
const { current } = require('../context');
const { load, patch } = require('./load');

function check(sql, dialect) {
  const inputs = current();
  if (!inputs || typeof sql !== 'string') return;
  const finding = engine.checkSql(sql, inputs.strings, dialect);
  if (finding) inputs.handle(finding);
}

const textOf = (arg) => (typeof arg === 'string' ? arg : arg && typeof arg === 'object' ? (arg.text ?? arg.sql) : undefined);

function guard(proto, methods, dialect, label, done) {
  if (!proto) return;
  let any = false;
  for (const method of methods) {
    any = patch(proto, method, (original) => function guarded(...args) {
      check(textOf(args[0]), dialect);
      return original.apply(this, args);
    }) || any;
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
  const mysql = load('mysql2');
  guard(mysql?.Connection?.prototype, ['query', 'execute'], 'mysql', 'mysql2.Connection', done);
  guard(mysql?.Pool?.prototype, ['query', 'execute'], 'mysql', 'mysql2.Pool', done);
  return done;
}

module.exports = { install, check };
