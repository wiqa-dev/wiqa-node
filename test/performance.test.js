'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const engine = require('../lib/engine');
const context = require('../lib/context');
const { Engine } = require('../lib/core');
const response = require('../lib/response');

// An independent wire client checks the pre-check against the shipped WASM, without using the gate.
const wasm = new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(
  path.join(__dirname, '../wasm/wiqa_engine.wasm'))), {}).exports;
function raw(op, args) {
  const parts = args.map((value) => {
    const bytes = Buffer.from(value);
    const size = Buffer.alloc(4);
    size.writeUInt32LE(bytes.length);
    return Buffer.concat([size, bytes]);
  });
  const input = Buffer.concat(parts);
  const ptr = wasm.wiqa_alloc(input.length);
  new Uint8Array(wasm.memory.buffer).set(input, ptr);
  const out = wasm.wiqa_call(op, ptr, input.length);
  wasm.wiqa_free(ptr, input.length);
  const start = Number((out >> 32n) & 0xffffffffn);
  const length = Number(out & 0xffffffffn);
  const text = Buffer.from(wasm.memory.buffer, start, length).toString('utf8');
  wasm.wiqa_free(start, length);
  return text;
}

test('scan gate agrees with WASM for harmless text and every single UTF-16 code unit', () => {
  const values = ['hello', 'مرحبا', 'hello (world)', '<b>hello</b>', 'time: 10:30', '&amp;', '%20', '\ud800'];
  for (let i = 0; i <= 0xffff; i++) values.push(String.fromCharCode(i));
  const expected = new Map();
  for (const line of raw(9, values).split('\n').filter(Boolean)) {
    const [index, kind] = line.split('\t');
    const at = Number(index);
    expected.set(at, [...(expected.get(at) || []), kind]);
  }
  assert.deepEqual(engine.scanValues(values), expected);
});

test('SQL word gate and UTF-8 bridge agree with WASM', () => {
  const users = ['hello', 'page2', '_name', 'مرحبا', 'hello world', '\ud800'];
  for (const dialect of ['', 'sqlite', 'postgresql', 'mysql']) {
    for (const user of users) {
      const sql = `SELECT '${user}' AS note`;
      assert.equal(engine.checkSql(sql, [user], dialect), null);
      assert.equal(raw(1, [sql, dialect, user]), '');
    }
  }
});

test('request strings retain body and header values before app mutations', () => {
  const facts = { body: { note: 'before' }, headers: { 'x-note': 'original' } };
  const state = new Engine({ logger: { warn() {} } }).begin(facts);
  facts.body.note = 'after';
  facts.headers['x-note'] = 'changed';
  assert.ok(state.inputs.strings.includes('before'));
  assert.ok(state.inputs.strings.includes('original'));
  assert.ok(!state.inputs.strings.includes('after'));
  assert.ok(!state.inputs.strings.includes('changed'));
});

test('collection preserves id arrays and embedded JSON treatment', () => {
  const inputs = context.collect({ body: { orderId: ['02001', '2002abc'], note: '{"id":"3000"}' }, path: '/4000' });
  for (const id of ['02001', '2001', '2002abc', '2002', '4000']) assert.ok(inputs.idValues.has(id));
  assert.ok(!inputs.idValues.has('3000'));
});

test('reference is allocated once, only when used', () => {
  const original = Engine.newReference;
  let calls = 0;
  Engine.newReference = () => { calls++; return '12345678'; };
  try {
    const state = new Engine({ guardQueries: false }).begin({ path: '/', headers: {} });
    assert.equal(calls, 0);
    assert.equal(state.ref, '12345678');
    assert.equal(state.ref, '12345678');
    assert.equal(calls, 1);
  } finally { Engine.newReference = original; }
});

test('single header pass preserves first origin and warning order', () => {
  assert.deepEqual(response.headerWarnings([
    ['Access-Control-Allow-Origin', '*'], ['access-control-allow-origin', 'https://example.com'],
    ['Set-Cookie', 'sid=hello'], ['access-control-allow-credentials', 'true'],
  ], true), [
    ['cors-*', 'cors-credentials-*'], ['cookie-httponly-sid', 'cookie-without-httponly:sid'],
    ['cookie-secure-sid', 'cookie-without-secure:sid'],
  ]);
});

test('a late reference fault remains harmless only in monitor mode', () => {
  const original = Engine.newReference;
  Engine.newReference = () => { throw Error('reference fault'); };
  try {
    const monitor = new Engine({ mode: 'monitor', guardQueries: false }).begin({ headers: {} });
    assert.equal(monitor.ref, '-');
    assert.equal(monitor.ref, '-');
    const block = new Engine({ mode: 'block', guardQueries: false }).begin({ headers: {} });
    assert.throws(() => block.ref, /reference fault/);
  } finally { Engine.newReference = original; }
});

test('ID collection preserves the separate read of accessor fields', () => {
  let reads = 0;
  const body = { get id() { return ++reads === 1 ? '111' : '222'; } };
  const inputs = context.collect({ body });
  assert.ok(inputs.strings.includes('111'));
  assert.ok(inputs.idValues.has('222'));
});

test('query, form and JSON text use one engine scan without changing findings', () => {
  const detect = require('../lib/detect');
  const facts = { queryPairs: [['q', 'hello (world)']], formPairs: [['formNote', 'time: 10:30']], body: { jsonNote: '<b>hello</b>' } };
  const expected = [...detect.scanQuery(facts.queryPairs), ...detect.scanForm(facts.formPairs), ...detect.scanJson(facts.body)];
  const original = engine.scanValues;
  let calls = 0;
  engine.scanValues = (values) => { calls++; return original(values); };
  try {
    assert.deepEqual(new Engine({ guardQueries: false }).scanRequest(facts), expected);
    assert.equal(calls, 1);
    engine.scanValues = () => new Map([[0, ['xss']], [1, ['xss']], [2, ['xss']]]);
    assert.deepEqual(new Engine({ guardQueries: false }).scanRequest(facts).map((finding) => finding.location),
      ['query.q', 'body.formNote', 'body.jsonNote']);
  } finally { engine.scanValues = original; }
});

test('prepared statement rows retain their preparation context', () => {
  const { DatabaseSync } = require('node:sqlite');
  new Engine();
  const db = new DatabaseSync(':memory:');
  try {
    const inputs = new context.RequestInputs();
    const statement = context.run(inputs, () => db.prepare('SELECT ? AS name'));
    assert.equal(statement.get("O'Brien").name, "O'Brien");
    assert.ok(inputs.stored.has("O'Brien"));
  } finally { db.close(); }
});

test('a short request that nests too deep is refused at the door, wherever it hides', () => {
  const deep = '['.repeat(300) + '1' + ']'.repeat(300);
  const places = {
    query: { queryPairs: [['q', deep]] }, key: { queryPairs: [[deep, '1']] }, header: { headers: { 'x-filter': deep } },
    cookie: { headers: { cookie: `a=1; f=${encodeURIComponent(deep)}` } },
    base64: { headers: { 'x-filter': Buffer.from(deep).toString('base64') } }, path: { path: `/${encodeURIComponent(deep)}` },
  };
  for (const [place, facts] of Object.entries(places)) {
    assert.equal(context.collect(facts).overflow, 'too-deep', place);
    assert.equal(context.lazily(facts).overflow, 'too-deep', place);
  }
  assert.ok(context.lazily({ headers: { cookie: `session=${'eyJhbGciOi.'.repeat(40)}` } })._facts, 'a long token alone is left unread');
});

test('a first read that fails leaves the request unread, never empty', () => {
  const inputs = context.lazily({ queryPairs: [['q', 'hello']], query: { q: 'hello' } });
  const pairs = inputs._facts.queryPairs;
  inputs._facts.queryPairs = { [Symbol.iterator]() { throw new RangeError('no stack left'); } };
  assert.throws(() => inputs.strings, RangeError);
  inputs._facts.queryPairs = pairs;
  assert.ok(inputs.strings.includes('hello'));
});

test('a short body is read late from a copy: what the app changes or takes out of it was sent all the same', () => {
  const body = JSON.parse('{"name":"x\' OR 1=1 --","password":"hunter22","__proto__":{"order_id":77},"items":[{"id":3}]}');
  const inputs = context.lazily({ body, path: '/' });
  assert.ok(inputs._facts, 'left unread');
  delete body.name;
  body.password = 'changed';
  body.items[0].id = 4;
  assert.deepEqual([...inputs.secrets], ['hunter22']);
  assert.ok(inputs.strings.includes("x' OR 1=1 --"));
  assert.ok(inputs.idValues.has('3') && inputs.idValues.has('77') && !inputs.idValues.has('4'));
});

test('a body with an operator, a long list or a deep value is read at once', () => {
  for (const body of [{ a: { $ne: 1 } }, { 'a[$ne]': '1' }, { a: Array(300).fill(1) }, { a: '['.repeat(300) }, { a: 'x'.repeat(5000) }, { a: new Date() }]) {
    assert.equal(context.lazily({ body, path: '/' })._facts, null);
  }
});

test('a statement that passed is let through without reading the request only when nothing can stand in it', () => {
  const sqlGuard = require('../lib/guards/sql');
  const sql = "SELECT * FROM unread WHERE name = '' OR '1'='1' AND id = ?";
  const ask = (value, rows = []) => {
    const inputs = context.lazily({ body: { q: value }, path: '/' });
    inputs.mode = 'block';
    require('../lib/stored').absorb(inputs, rows);
    let stopped = false;
    try { context.run(inputs, () => sqlGuard.check(sql, 'sqlite')); } catch (error) { if (!(error instanceof context.WiqaBlocked)) throw error; stopped = true; }
    return { stopped, read: inputs._facts === null };
  };
  assert.deepEqual(ask('shoes'), { stopped: false, read: true });
  assert.deepEqual(ask('shoes'), { stopped: false, read: false });
  assert.ok(ask('shoes', [{ name: "' OR '1'='1" }]).stopped, 'read back from the database');
  for (const value of ["' OR '1'='1", 'JyBPUiAnMSc9JzE=', "%27 OR '1'='1", '{"a": "\' OR \'1\'=\'1"}']) assert.ok(ask(value).stopped, value);
});

test('what is read late is what was sent: a header given twice is copied, and padding that trim() takes off hides nothing', () => {
  const headers = { 'x-tenant': ['before'] };
  const inputs = context.lazily({ path: '/', headers });
  headers['x-tenant'][0] = 'after';
  assert.ok(inputs.headerValues.has('before') && !inputs.headerValues.has('after'));
  for (const text of ['\ufeffabc', 'a'.repeat(1001)]) assert.equal(context.lazily({ path: '/', body: { a: text } }).unreadEssence(), null);
  assert.ok(context.lazily({ path: '/', body: { a: 'shoes' } }).unreadEssence());
});

test('the texts the engine is not sent are nothing in the essence', () => {
  const engine = require('../lib/engine');
  assert.equal(engine.essence(['name', 'a1', '0100', 'x_y', 'ordering']), '');
  assert.ok(engine.essence(['name', 'UNION']).includes('union'));
  assert.equal(engine.essenceKept(["x' or 1=1", 'name']), engine.essence(["x' or 1=1"]));
  assert.equal(engine.essenceKept(["x' or 1=1"]), engine.essence(["x' or 1=1"]), 'the second time too');
});
