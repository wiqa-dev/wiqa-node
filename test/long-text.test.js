'use strict';
// A long text inside a statement, a key or an address must not hold the server, and a privileged field
// must be read wherever it stands in the statement.
const test = require('node:test');
const assert = require('node:assert/strict');
const { columnValues, writtenColumns } = require('../lib/sql-write');
const engine = require('../lib/engine');
const mass = require('../lib/mass');
const { isLoginAttempt } = require('../lib/response');
const { asBrowser } = require('../lib/redirect');
const { htmlRule } = require('../lib/allow');

const LONG = 200_000;
const LIMIT_MS = 1500;
const quick = (name, run) => {
  const start = performance.now();
  run();
  const took = performance.now() - start;
  assert.ok(took < LIMIT_MS, `${name} took ${Math.round(took)} ms`);
};

test('a long text takes no time', () => {
  for (const piece of [' ', "''", '(', ')', ',', '=', '?', ' wher', 'a', '\\', '\\x', '"', '`', '/*', '-- ', '#']) {
    const text = piece.repeat(LONG);
    quick(`update ${piece}`, () => columnValues(`UPDATE users SET bio = '${text}x', role = 'user' WHERE id = 1`, []));
    quick(`update, open quote ${piece}`, () => columnValues(`UPDATE users SET bio = '${text}`, []));
    quick(`mysql ${piece}`, () => columnValues(`UPDATE users SET bio = '${text}', a = "${text}`, [], true));
    quick(`bare ${piece}`, () => writtenColumns(`UPDATE users SET ${text}`, []));
    quick(`insert ${piece}`, () => columnValues(`INSERT INTO users (bio, role) VALUES ('${text}', 'user')`, []));
    quick(`insert, not closed ${piece}`, () => columnValues(`INSERT INTO users (bio) VALUES (${text}'`, []));
  }
  quick('address', () => asBrowser(`/a${' '.repeat(LONG)}b`));
  const allowed = htmlRule({ '/posts': ['blocks.html'] });
  quick('field name', () => allowed('/posts', { kind: 'xss', location: `body.${'['.repeat(LONG)}` }));
  quick('path', () => allowed(`/${'/'.repeat(LONG)}x`, { kind: 'xss', location: 'body.a' }));
});

test('the privileged column is read behind a function, a cast and a quoted keyword', () => {
  const role = (sql, params) => Object.fromEntries(columnValues(sql, params)).role;
  assert.equal(role('INSERT INTO users (name, role) VALUES (lower(?), ?)', ['Ali', 'admin']), 'admin');
  assert.equal(role('UPDATE users SET name = coalesce(?, name), role = ? WHERE id = ?', ['Ali', 'admin', 1]), 'admin');
  assert.equal(role('UPDATE users SET role = $1::text WHERE id = $2', ['admin', 1]), 'admin');
  assert.equal(role("UPDATE users SET bio = 'the place where I live', role = 'admin' WHERE id = 1", []), 'admin');
  assert.equal(asBrowser('\u0001 \\\\evil.com\t \n'), '//evil.com');
  assert.ok(htmlRule({ '/posts/*': ['blocks.html'] })('/posts/7/', { kind: 'xss', location: 'body.blocks[2][html]' }));
});

test('the privileged column is read past comments, double quotes and backslashes', () => {
  for (const [sql, params] of [
    ["UPDATE users SET name='O\\'Brien', role='admin' WHERE id=1", []],
    ["UPDATE users SET bio=\":(\", role='admin' WHERE id=1", []],
    ["UPDATE users SET bio='C:\\', role='admin' WHERE id=1", []],
    ["UPDATE users SET bio=\"a\\\", b\", role=\"admin\" WHERE id=1", []],
    ["INSERT INTO users (bio, role) VALUES (\":(\", 'admin')", []],
    ["INSERT INTO users (bio, role) VALUES (E'it\\'s (', N'admin')", []],
    ["UPDATE users SET name=?, /* access */ role=? WHERE id=?", ["a", "admin", 1]],
    ["UPDATE users SET name=?, -- access\n role=? WHERE id=?", ["a", "admin", 1]],
    ["UPDATE users SET -- profile\n role=? WHERE id=?", ["admin", 1]],
    ["UPDATE users SET name=? /* why? */, role=? WHERE id=?", ["a", "admin", 1]],
    ["UPDATE users SET name=?, -- user's level\n role=? WHERE id=?", ["a", "admin", 1]],
    ["UPDATE users SET name=?, # user's level\n role=? WHERE id=?", ["a", "admin", 1]],
    ["UPDATE users SET data = data #> '{a}', role=? WHERE id=?", ["admin", 1]],
    ['UPDATE users SET title = :where, role = :role', { where: 'x', role: 'admin' }],
    ['UPDATE users SET title = @returning, role = @role', { returning: 'x', role: 'admin' }],
    ['UPDATE users SET title = $where, role = $role', { where: 'x', role: 'admin' }],
    ['UPDATE users SET title = x.where, role = ? FROM x', ['admin']],
  ]) assert.ok(writtenColumns(sql, params).some(([column, value]) => column === 'role' && value === 'admin'), sql);
});

const inputsOf = (massBody) => ({ massAssignment: 'log', massBody });

test('thousands of spellings of one field are compared at once', () => {
  const body = {};
  for (let n = 0; n < 16_384; n++) body[`r${n.toString(2).padStart(14, '0').replaceAll('0', '-').replaceAll('1', '_')}ole`] = n % 2 ? 'u' : { a: n };
  const written = Object.fromEntries(Object.keys(body).map((key) => [key, 'other']));
  quick('spellings', () => assert.equal(mass.checkDocument(inputsOf(body), written, 'mongo'), null));
  const zeros = Object.fromEntries(Object.keys(body).map((key, n) => [key, Object.fromEntries(Array.from({ length: 14 }, (_, b) => [b, n >> b & 1 ? 0 : -0]))]));
  quick('zeros', () => assert.equal(mass.checkDocument(inputsOf(zeros), written, 'mongo'), null));
  quick('many documents', () => mass.checkDocument(inputsOf(body), Array.from({ length: 2000 }, () => ({ role: 'other' })), 'mongo'));
  quick('verbatim', () => assert.equal(mass.checkDocument(inputsOf(body), body, 'mongo').detail, 'role'));
});

test('a written value is the sent one when it is stored as the same', () => {
  const found = (sent, written) => mass.checkDocument(inputsOf({ role: sent }), { role: written }, 'mongo') !== null;
  for (const [sent, written] of [['admin', 'admin'], ['1', 1], ['true', true], [1, true], ['T', true], [true, 'TRUE'], [false, 0],
    [{ a: 1, b: [2] }, { b: [2], a: 1 }], [['x'], ['x']]]) assert.ok(found(sent, written), JSON.stringify([sent, written]));
  for (const [sent, written] of [['admin', 'user'], ['1', false], [true, 'yes'], [{ a: 1 }, { a: 2 }], [['x'], 'x'], ['null', null], ['admin', ['admin']]]) {
    assert.ok(!found(sent, written), JSON.stringify([sent, written]));
  }
});

test('an object is found whatever else was sent that reads like it', () => {
  const zero = { permissions: { del: 0 }, x: { permissions: { del: -0 } } };
  assert.ok(mass.checkDocument(inputsOf(zero), { permissions: { del: 0 } }, 'mongo'));
  const marked = { permissions: { del: 'z' }, x: { permissions: { del: -0 } } };
  assert.ok(mass.checkDocument(inputsOf(marked), { permissions: { del: 'z' } }, 'mongo'));
});

test('values inside values take no time', () => {
  const nested = (piece, count, end = '') => Array.from({ length: count }, (_, n) => piece.repeat(n + 1) + end);
  quick('list', () => assert.equal(engine.checkSql(`SELECT a FROM t WHERE id IN (${'1,'.repeat(2400)}1)`, nested('1,', 600, '1'), 'postgresql'), null));
  quick('folders', () => engine.checkPath(`/app${Array.from({ length: 7000 }, (_, n) => `/${n}`).join('')}`, Array.from({ length: 40_000 }, (_, n) => `/${n % 7000}/${n % 7000 + 1}`)));
  quick('template', () => assert.ok(engine.checkTemplate(')'.repeat(500_000), nested(')', 700), 'jinja')));
  quick('shell', () => assert.ok(engine.checkShell(`echo ${';'.repeat(500_000)}`, nested(';', 700), false)));
  for (const [syntax, mark] of [['pug', '-'], ['mako', '%']]) {
    const lines = Array.from({ length: 20_000 }, (_, n) => `${mark} v${n};`);
    quick(syntax, () => assert.equal(engine.checkTemplate(`p x ${lines.join(' ')}`, lines, syntax), null));
    assert.ok(engine.checkTemplate(`p x ${lines.join(' ')}\n ${lines[9]}`, lines, syntax));
  }
});

test('the engine answers at once whatever the shape and the number of the values', () => {
  const values = Array.from({ length: 20_000 }, (_, n) => `it's;${n}`);
  const rows = values.map((value) => `('${value.replaceAll("'", "''")}')`).join(',');
  quick('sql', () => assert.equal(engine.checkSql(`INSERT INTO t (a) VALUES ${rows}`, values, 'postgresql'), null));
  quick('sql, attack', () => assert.ok(engine.checkSql(`INSERT INTO t (a) VALUES ${rows}, ('x') -- ')`, [...values, "x') -- "], 'postgresql')));
  quick('shell', () => engine.checkShell(`echo ${values.join(' ')}`, values, false));
  quick('argv', () => assert.ok(engine.checkArgv(['git', ...values, '--output=x'], [...values, '--output=x'])));
  quick('path', () => assert.equal(engine.checkPath('/srv/app/x.txt', values.map((v) => `/%41${v}`)), null));
  quick('template', () => assert.equal(engine.checkTemplate(`hi ${values.join(' ')}`, values, 'jinja'), null));
  quick('regex', () => engine.regexRisk('\\('.repeat(LONG)));
  const header = 'multipart/form-data; boundary=XX';
  const part = (text) => Buffer.from(`--XX\r\nContent-Disposition: form-data; ${text}\r\n\r\nx\r\n--XX--\r\n`);
  quick('part header', () => new engine.Scan(['multipart', header]).push(part(`name="${'\\"'.repeat(30_000)}"`)));
  quick('boundary', () => new engine.Scan(['multipart', `multipart/form-data; boundary=${'-'.repeat(15_000)}X`]).push(Buffer.alloc(1_000_000, '-')));
  assert.equal(engine.regexRisk('(\\(a+)+'), true);
  let nested = { password: 'x' };
  for (let n = 0; n < 20_000; n++) nested = { variables: nested };
  quick('nested variables', () => isLoginAttempt(nested));
});

test('text read back is judged again when there is more of it, and a long article does not hold a page', () => {
  const { RequestInputs, run } = require('../lib/context');
  const { absorb } = require('../lib/stored');
  const { check } = require('../lib/guards/sql');
  const inputs = new RequestInputs('/a');
  inputs.mode = 'block';
  const sql = "SELECT * FROM notes WHERE author = 'x' OR 1=1 -- '";
  run(inputs, () => {
    absorb(inputs, [{ note: "Today's stock; the dog's item is 'new' and good. ".repeat(4000) }]);
    quick('statements after a long article', () => { for (let i = 0; i < 100; i++) check('SELECT * FROM p WHERE id > ?', 'sqlite'); });
    check(sql, 'sqlite'); // it passes, for nothing that was read back stands in it
    absorb(inputs, [{ name: "x' OR 1=1 -- " }]);
    assert.throws(() => check(sql, 'sqlite'), { name: 'WiqaBlocked' });
  });
});
