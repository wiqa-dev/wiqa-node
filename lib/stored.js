'use strict';
// Second-order injection: an attack saved earlier (a user name like  x' OR 1=1-- , a file title with
// ; rm -rf) that does nothing when it is stored, and goes off later when the app reads it back from the
// database and puts it into a query or a command by hand. The request that triggers it carries nothing
// suspicious, so request-only checks never see it.
//
// While a request runs, text the app reads back from its database (SQL rows, MongoDB documents) is kept
// for that request only. When a statement or a shell command is about to run, that text is judged the
// same way user input is: stored text that changes the statement's structure is the attack. Stored text
// the app uses safely (bound parameters, quotes escaped, a value inside a string literal) never fires.
// Only text that could change a statement is kept: it needs a quote, a statement separator, a comment,
// a shell operator or brackets. Numbers, names, Arabic text and lists like "1,2,3" are never kept.
// Budgets per request, no length limit per text: a stored name padded to any length is still kept.
const { AsyncResource } = require('node:async_hooks');
const engine = require('./engine');
const { harmless } = require('./context');
const { values } = require('./arrays');
const MAX_STORED = 20_000;            // risky texts kept
const MAX_STORED_CHARS = 8_000_000;   // their total length (the same budget as a request's own text)
const MAX_NODES = 500_000;            // values visited per result
const MAX_DEPTH = 6;
const MAX_PASSED = 1000;              // statements remembered as judged
const MIN_LEN = 3;
const RISKY = /['"`;|&$<>]|--|\/\*|#|\(\s*select\b|\bunion\b/i;

const MOST_WAITING = 2000;            // texts that wait to be looked at, and their total length
const MOST_WAITING_CHARS = 1_000_000;

function keep(inputs, text) {
  if (!RISKY.test(text)) return;
  if (!inputs._stored) inputs._stored = new Set();
  const kept = inputs._stored;
  if (kept.has(text) || kept.size >= MAX_STORED) return;
  const used = inputs.storedChars || 0;
  if (used + text.length > MAX_STORED_CHARS) return;
  kept.add(text);
  inputs.storedChars = used + text.length;
}

/** Texts that were read back and wait until a statement asks (inputs.stored): most requests never do. */
class Waiting {
  constructor() { this.texts = []; this.chars = 0; }

  add(inputs, text) {
    if (text.length < MIN_LEN) return;
    this.texts.push(text);
    this.chars += text.length;
    if (this.texts.length >= MOST_WAITING || this.chars >= MOST_WAITING_CHARS) this.take(inputs);
  }

  take(inputs) {
    if (!this.texts.length) return;
    const { texts } = this;
    this.texts = [];
    this.chars = 0;
    for (const text of texts) keep(inputs, text);
  }
}

/** The texts that were read back as engine.mayBeRewritten looks at them. */
function essence(inputs) {
  const kept = inputs.stored;
  if (!kept) return '';
  const before = inputs.storedEssence || { kept, count: 0, text: '' };
  if (before.kept === kept && before.count === kept.size) return before.text;
  const from = before.kept === kept ? before : { count: 0, text: '' };
  const text = from.text + engine.essenceKept([...kept].slice(from.count));
  inputs.storedEssence = { kept, count: kept.size, text };
  return text;
}

/** Keep the risky text found in a database result (rows, a document, a list of documents). */
const absorb = harmless('absorb', function absorb(inputs, result) {
  if (!inputs || result === null || result === undefined) return;
  const waiting = inputs.waiting || (inputs.waiting = new Waiting());
  let visited = 0;
  const walk = (node, depth) => {
    visited += 1;
    if (visited > MAX_NODES || depth > MAX_DEPTH || node === null || node === undefined) return;
    if (typeof node === 'string') { waiting.add(inputs, node); return; }
    if (Array.isArray(node)) { for (const item of values(node)) walk(item, depth + 1); return; }
    // only rows: plain objects (pg, mysql2, sqlite, the MongoDB driver) and Mongoose documents. Driver
    // objects (a statement, a connection) are never read, so the app's own SQL text is never kept.
    if (typeof node !== 'object') return;
    const proto = Object.getPrototypeOf(node);
    let row = null;
    if (proto === null) row = node;
    else if (Buffer.isBuffer(node) || node._bsontype) return;
    else if (proto === Object.prototype) row = node;
    else if (typeof node.toObject === 'function' && node.$__ !== undefined) row = node.toObject();
    if (!row) return;
    for (const name in row) { // half the time of Object.values()
      const value = row[name];
      if (typeof value === 'string' && depth < MAX_DEPTH && visited < MAX_NODES) { visited += 1; waiting.add(inputs, value); }
      else walk(value, depth + 1);
    }
  };
  walk(result, 0);
});

/** The rows inside a driver's answer: pg {rows}, mysql2 [rows, fields], or the rows themselves. */
const rowsOf = (result) => (result && typeof result === 'object' && Array.isArray(result.rows) ? result.rows : result);

/** The callback that takes the answer, and the one that takes each row (sqlite3's each has both, and calls it from outside the request). args is changed. */
function watchCallbacks(inputs, args) {
  for (let i = 0; i < args.length; i += 1) {
    const callback = args[i];
    if (typeof callback !== 'function') continue;
    args[i] = function readBack(...given) {
      if (!given[0]) absorb(inputs, rowsOf(given[1]));
      return callback.apply(this, given);
    };
    if (i < args.length - 1) args[i] = AsyncResource.bind(args[i]);
  }
}

/** Rows an object hands out as events: mysql2's 'result' (query().stream() reads them too), pg's 'row'. Not by a listener: pg keeps no rows once it has one. */
function watchEvents(inputs, emitter, name) {
  if (typeof emitter?.emit !== 'function' || watchedEmitters.has(emitter)) return;
  watchedEmitters.add(emitter);
  const { emit } = emitter;
  try {
    emitter.emit = function told(event, ...given) {
      if (event === name) absorb(inputs, given[0]);
      return emit.call(this, event, ...given);
    };
  } catch { /* a frozen object: its rows are not kept */ }
}
const watchedEmitters = new WeakSet();

/**
 * Watch one database call for what it reads back: a promise, a callback (last argument), or a
 * prepared statement whose get/all/iterate return rows. args may be changed (the callback is wrapped).
 * events: does the driver hand out rows by an object of this one call? sqlite3 returns the connection.
 */
function watchRead(inputs, args, call, events = false) {
  if (!inputs) return call(args);
  watchCallbacks(inputs, args);
  // pg: a Query, a Cursor or a QueryStream (it keeps its cursor inside) the app made itself
  if (typeof args[0]?.submit === 'function') watchEvents(inputs, args[0].cursor ?? args[0], 'row');
  const result = call(args);
  if (events && typeof args.at(-1) !== 'function') watchEvents(inputs, result, 'result');
  // mysql2 answers through events: its query object has a then() that only throws
  if (result && typeof result.then === 'function' && typeof result.on !== 'function' && typeof result.toSQL !== 'function') {
    result.then((value) => absorb(inputs, rowsOf(value)), () => {});
  }
  return result;
}

/** A prepared statement (node:sqlite, better-sqlite3): rows from get/all/iterate are kept too. */
function watchStatement(inputs, statement) {
  if (!inputs || !statement || typeof statement !== 'object') return statement;
  for (const method of ['get', 'all']) {
    const original = statement[method];
    if (typeof original !== 'function') continue;
    try {
      statement[method] = function readBack(...args) {
        const rows = original.apply(this, args);
        absorb(inputs, rows);
        return rows;
      };
    } catch { /* a frozen statement: its rows are not kept */ }
  }
  return statement;
}

/**
 * The second-order finding for a statement or a command, or null. judge(values) -> finding.
 * about: what is judged. The same one again, with nothing read back since it passed, has the same answer.
 */
const secondOrder = harmless('secondOrder', function secondOrder(inputs, about, judge) {
  const kept = inputs?.stored;
  if (!kept || !kept.size) return null;
  if (!inputs.storedPassed) inputs.storedPassed = new Map(); // -> how many texts were kept then; none ever goes
  if (inputs.storedPassed.get(about) === kept.size) return null;
  const fresh = new Set(inputs.strings);
  const stored = [...kept].filter((s) => !fresh.has(s)); // the user's own text is a first-order case
  if (!stored.length) return null;
  const finding = judge(stored);
  if (!finding && inputs.storedPassed.size < MAX_PASSED) inputs.storedPassed.set(about, kept.size);
  return finding ? { kind: 'second-order-injection', location: finding.location, detail: finding.kind } : null;
});

module.exports = { absorb, essence, watchCallbacks, watchRead, watchStatement, secondOrder, rowsOf };
