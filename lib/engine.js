'use strict';
// Bridge to the Rust engine compiled to WebAssembly. Loaded once, synchronously, before any hook is
// installed (so the engine's own file read is never checked by the path guard).
const fs = require('node:fs');
const path = require('node:path');

const OP = { sql: 1, shell: 2, argv: 3, path: 4, userHosts: 5, classify: 6, regex: 7, xss: 8, scan: 9, record: 10, template: 11, forms: 12, rewritten: 13, cores: 14, essence: 15 };
const encoder = new TextEncoder();
const decoder = new TextDecoder();

const wasmFile = path.join(__dirname, '..', 'wasm', 'wiqa_engine.wasm');
const exports_ = new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(wasmFile)), {}).exports;

/** Writes the args into the engine's memory as (length, bytes) pairs: [pointer, size]. */
function send(args) {
  const parts = args.map(String);
  const sizes = [];
  let total = 0;
  for (const part of parts) {
    const size = Buffer.byteLength(part);
    sizes.push(size);
    total += 4 + size;
  }
  const ptr = exports_.wiqa_alloc(total);
  try {
    const view = new DataView(exports_.memory.buffer);
    const bytes = new Uint8Array(exports_.memory.buffer);
    let at = ptr;
    for (let i = 0; i < parts.length; i++) {
      view.setUint32(at, sizes[i], true);
      encoder.encodeInto(parts[i], bytes.subarray(at + 4, at + 4 + sizes[i]));
      at += 4 + sizes[i];
    }
  } catch (error) {
    exports_.wiqa_free(ptr, total);
    throw error;
  }
  return [ptr, total];
}

function call(op, args) {
  const [ptr, total] = send(args);
  let packed;
  try { packed = exports_.wiqa_call(op, ptr, total); } finally { exports_.wiqa_free(ptr, total); }
  const outPtr = Number((packed >> 32n) & 0xffffffffn);
  const outLen = Number(packed & 0xffffffffn);
  try {
    return outLen ? decoder.decode(new Uint8Array(exports_.memory.buffer, outPtr, outLen)) : '';
  } finally { exports_.wiqa_free(outPtr, outLen); }
}

function finding(line) {
  if (!line) return null;
  const [kind, location, detail] = line.split('\t');
  return { kind, location, detail };
}

// Only user values that appear in the text can change it; sending just those keeps calls small.
// With thousands of values the engine, which looks for all of them at once, is quicker than one search for each.
const ONE_BY_ONE = 100_000_000; // values times characters of text
const present = (text, users) => {
  const few = users.length * text.length <= ONE_BY_ONE;
  return users.filter((u) => u && (few ? text.includes(u) : u.length <= text.length));
};
const SQL_SIMPLE = /^[A-Za-z0-9_]+$/;
const SQL_WORDS = new Set(('or and not union select insert update delete drop exec execute sleep benchmark waitfor '
  + 'having order group limit offset like null into from where').split(' '));

// sql::meaningful is false for an ASCII word that is not one of its keywords.
const mayMatter = (user) => !SQL_SIMPLE.test(user) || SQL_WORDS.has(user.toLowerCase());

/**
 * What an app may make of these texts that could be an attack by itself (wiqa-engine/src/forms.rs), up to `most` bytes
 * long: to be looked for in lower(statement).
 */
function forms(users, kind, most) {
  const out = users.length ? call(OP.forms, [most, kind, ...users]) : '';
  return out ? JSON.parse(out) : [];
}
// only ASCII letters: the others may change their length with their case
const lower = (text) => (/[A-Z]/.test(text) ? text.replace(/[A-Z]+/g, (letters) => letters.toLowerCase()) : text);

/** A longer statement is not looked at in a moment first. */
const LONG_PLAIN = 10_000;
const MAX_CORES = 2_000;
const cores = new Map(); // statement -> its cores (wiqa-engine/src/glance.rs), kept for the process

function coresOf(sql) {
  let its = cores.get(sql);
  if (its) return its;
  const out = call(OP.cores, [lower(sql)]);
  its = out ? JSON.parse(out) : [];
  cores.set(sql, its);
  if (cores.size > MAX_CORES) cores.delete(cores.keys().next().value);
  return its;
}

/** What is left of these texts when all that an app may add, drop or spell in another way is gone. */
const essence = (users) => {
  const texts = users.filter(mayMatter); // the others are nothing in it
  return texts.length ? call(OP.essence, texts) : '';
};

const kept = new Map(); // text -> its essence, of those that come back with every request
const MOST_KEPT = 1000;
const LONGEST_KEPT = 512;

/** essence() for texts that many requests share: the browser's name, rows of the app's own tables. Never for what a user typed. */
function essenceKept(texts) {
  if (texts.length > 50) return essence(texts);
  let all = '';
  for (const text of texts) {
    if (text.length > LONGEST_KEPT) { all += essence([text]); continue; }
    let one = kept.get(text);
    if (one === undefined) {
      if (kept.size >= MOST_KEPT) kept.clear();
      kept.set(text, one = essence([text]));
    }
    all += one;
  }
  return all;
}

/**
 * Can what an app made of the user's texts stand in this statement as an attack? false is certain, and spares making their
 * forms. of(): the essence of the texts, asked for only when the statement has anything that an attack could be a part of.
 */
function mayBeRewritten(sql, of) {
  if (sql.length > LONG_PLAIN) return true;
  const its = coresOf(sql);
  if (!its.length) return false;
  const texts = of();
  return its.some((core) => texts.includes(core));
}

/** Is there nothing in this statement that could be an attack, whatever an app made of any text? true is certain. */
const isPlain = (sql) => sql.length <= LONG_PLAIN && !coresOf(sql).length;

/** For a statement longer than this, what an app may make of the texts is not brought here. */
const LONG_STATEMENT = 20_000;

/** The statement against what the app may have made of these texts; made(): their forms, when somebody keeps them. */
function checkRewritten(sql, users, dialect = '', made = null) {
  if (!users.length) return null;
  return made && sql.length <= LONG_STATEMENT ? checkSql(lower(sql), made(), dialect) : finding(call(OP.rewritten, [lower(sql), dialect, ...users]));
}

function checkSql(sql, users, dialect = '') {
  const hits = present(sql, users).filter(mayMatter);
  return hits.length ? finding(call(OP.sql, [sql, dialect, ...hits])) : null;
}

function checkShell(command, users, windows = process.platform === 'win32') {
  const hits = present(command, users);
  return hits.length ? finding(call(OP.shell, [command, windows ? '1' : '0', ...hits])) : null;
}

function checkArgv(argv, users) {
  const given = new Set(argv.map(String)); // only a whole argument can be an option the user chose
  const hits = users.filter((u) => u && given.has(u));
  return hits.length ? finding(call(OP.argv, [argv.length, ...argv, ...hits])) : null;
}

function checkPath(target, users) {
  // a percent-encoded value (..%2f..%2f) is compared decoded too, so keep every encoded one
  const hits = [...new Set([...present(target, users), ...users.filter((u) => u.includes('%'))])];
  return hits.length ? finding(call(OP.path, [target, ...hits])) : null;
}

const userHosts = (strings) => {
  const out = call(OP.userHosts, strings);
  return out ? out.split('\n') : [];
};
/** User text that is code in a template. syntax: ejs, handlebars, jinja, pug, lodash, mako. */
function checkTemplate(source, users, syntax) {
  const hits = present(source, users).filter((u) => u.length > 1);
  return hits.length ? finding(call(OP.template, [source, syntax, ...hits])) : null;
}

/** Which record a statement names (wiqa-engine/src/record.rs), or null. */
function recordsOf(sql, dialect, table) {
  const out = call(OP.record, [sql, dialect, table]);
  if (!out) return [];
  return out.split('\x1e').map((one) => {
    const [verb, written, mentioned, selected, ...conditions] = one.split('\n');
    return { verb, table: written, mentioned: mentioned.split(','), selected, conditions: conditions.map((line) => {
      const [read, ...values] = line.split('\t');
      const [column, cast = '', either = ''] = read.split('\x1f'); // CAST(id AS text); an arm of an OR
      return { column, cast, either: either !== '', values };
    }) };
  });
}

const classify = (address) => call(OP.classify, [address]) || null;
const regexRisk = (value) => call(OP.regex, [value]) === '1';
const xssRisk = (value) => call(OP.xss, [value]) === '1';
const SCAN_MARKERS = /[(:<&%]/;
const needsScan = (value) => SCAN_MARKERS.test(value);

/** Risky values among `values`: Map index -> ['regex' | 'xss', ...]. One engine call for all. */
function scanValues(values) {
  const risky = new Map();
  // detect.rs: regex_risk needs '('; xss_risk needs one of '<', ':', '&', '%'.
  const indices = [];
  const candidates = [];
  for (let i = 0; i < values.length; i++) {
    const value = String(values[i]);
    if (needsScan(value)) { indices.push(i); candidates.push(value); }
  }
  if (!candidates.length) return risky;
  const out = call(OP.scan, candidates);
  for (const line of out ? out.split('\n') : []) {
    const [index, kind] = line.split('\t');
    const i = indices[Number(index)];
    risky.set(i, [...(risky.get(i) || []), kind]);
  }
  return risky;
}

const SCAN_PIECE = 65_536;
const lost = new FinalizationRegistry((scan) => exports_.wiqa_scan_free(scan));

/**
 * An upload judged while it arrives. args: ['file', field, name, type] or ['multipart', the request's Content-Type].
 * push(bytes) and finish() return what the piece revealed: ['finding', field, detail], ['field', name, value],
 * ['file', field, name] or ['overflow'].
 */
class Scan {
  constructor(args) {
    const [ptr, size] = send(args);
    this.scan = exports_.wiqa_scan_new(ptr, size);
    exports_.wiqa_free(ptr, size);
    lost.register(this, this.scan, this);
  }

  step(piece) {
    if (!this.scan) return [];
    const size = piece ? piece.length : 0;
    const ptr = exports_.wiqa_alloc(size + 4); // the last 4 bytes take the answer's length
    if (size) new Uint8Array(exports_.memory.buffer).set(piece, ptr);
    const out = exports_.wiqa_scan_step(this.scan, ptr, size, piece ? 0 : 1, ptr + size);
    const length = new DataView(exports_.memory.buffer).getUint32(ptr + size, true);
    exports_.wiqa_free(ptr, size + 4);
    if (!length) return [];
    const answer = Buffer.from(new Uint8Array(exports_.memory.buffer, out, length)); // a copy
    exports_.wiqa_free(out, length);
    const parts = [];
    for (let at = 0; at < length;) {
      const end = at + 4 + answer.readUInt32LE(at);
      parts.push(answer.toString('utf8', at + 4, end));
      at = end;
    }
    return Array.from({ length: parts.length / 3 }, (_, i) => parts.slice(i * 3, i * 3 + 3));
  }

  push(bytes) {
    const events = [];
    for (let at = 0; at < bytes.length; at += SCAN_PIECE) events.push(...this.step(bytes.subarray(at, at + SCAN_PIECE)));
    return events;
  }

  finish() {
    const events = this.step(null);
    this.close();
    return events;
  }

  close() {
    if (!this.scan) return;
    lost.unregister(this);
    exports_.wiqa_scan_free(this.scan);
    this.scan = 0;
  }
}

module.exports = { Scan, checkSql, checkRewritten, mayBeRewritten, isPlain, essence, essenceKept, forms, lower, checkTemplate, recordsOf, checkShell, checkArgv, checkPath, userHosts, classify, regexRisk, xssRisk, scanValues, needsScan };
