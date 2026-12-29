'use strict';
// The app splits, decodes, tidies or changes the case of a value before it glues it into a statement or a command.
// The same cases as wiqa-python/tests/test_rewritten.py.
const test = require('node:test');
const assert = require('node:assert/strict');
const { RequestInputs, run } = require('../lib/context');
const sql = require('../lib/guards/sql');

function within(strings, fn) {
  const inputs = new RequestInputs();
  inputs.strings = strings;
  const found = [];
  inputs.report = (f) => found.push(f);
  run(inputs, () => fn(inputs));
  return found;
}

const ATTACK = "x' or '1'='1";
const REWRITTEN = [
  ['upper case', ATTACK, ATTACK.toUpperCase()],
  ['a capital first', ATTACK, "X' or '1'='1"],
  ['one item of a list', `red, ${ATTACK} ,blue`, ATTACK],
  ['one line', `a\n${ATTACK}\nb`, ATTACK],
  ['one word', "red x'or'1'='1 blue", "x'or'1'='1"],
  ['single spaces', "x'   or  '1'='1", ATTACK],
  ['no spaces', ATTACK, "x'or'1'='1"],
  ['no tags', "x' o<b>r '1'='1", ATTACK],
  ['decoded once more', 'x%27 or %271%27=%271', ATTACK],
  ['decoded twice more', 'x%2527 or %25271%2527=%25271', ATTACK],
  ['read as HTML', 'x&#39; or &#x27;1&apos;=&#39;1', ATTACK],
  ['escaped for another server', ATTACK, "x\\' or \\'1\\'=\\'1"],
  ['upper case, not ASCII', `é${ATTACK}`, `É${ATTACK.toUpperCase()}`],
  ['another alef', "\u0623\u062d\u0645\u062f' or '1'='1", "\u0627\u062d\u0645\u062f' or '1'='1"],
  ['other Arabic letters in the attack too', "x' or '\u0623\u0649\u0629'='\u0627", "x' or '\u0627\u064a\u0647'='\u0627"],
  ['no Arabic vowels', "\u0645\u064f\u062d' or '\u0645\u064f'='\u0645", "\u0645\u062d' or '\u0645'='\u0645"],
  ['Arabic digits as Latin ones', "x' or \u0661=\u0661", "x' or 1=1"],
  ['full width signs as usual ones', "x\uff07 or \uff11=1", "x' or 1=1"],
  ['a curly quote as a straight one', "x\u2019 or 1=1", "x' or 1=1"],
  ['no accents', "jos\u00e9' or '\u00e9'='e", "jose' or 'e'='e"],
  ['another name before it', "a.b_c' or 1=1", "a b c' or 1=1"],
  ['no zeros in front', "0100' or 1=1", "100' or 1=1"],
  ['cut at a length', "x' or 1=1 or 'abc'='abcdefgh", "x' or 1=1 or 'abc'='"],
  ['cut after a comment', "x' or 1=1 -- and more", "x' or 1=1 -- an"],
  ['turned around', " -- 1=1 ro 'x", "x' or 1=1 -- "],
];
for (const [name, sent, used] of REWRITTEN) {
  test(`a value the app rewrote is still the user's: ${name}`, () => {
    const found = within([sent], () => sql.check(`SELECT * FROM users WHERE name = '${used}'`, 'postgresql'));
    assert.equal(found[0]?.kind, 'sql-injection');
  });
}

test('a rewritten attack is not learned as a statement of the app', () => {
  const statement = "SELECT id FROM learned WHERE name = 'x' or '2'='2'";
  within(["a,x' or '2'='2"], () => sql.check(statement, 'sqlite'));
  assert.equal(within(["x' or '2'='2"], () => sql.check(statement, 'sqlite')).length, 1);
});

test('a statement learned while the app turned the text around in its own way excuses no attack', () => {
  const statement = "SELECT id FROM turned WHERE name = 'x' or '3'='3'";
  assert.equal(within(['eCcgb3IgJzMnPSczJw=='], () => sql.check(statement, 'sqlite')).length, 0); // in an encoding nobody asked about
  assert.equal(within(["x' or '3'='3"], () => sql.check(statement, 'sqlite')).length, 1);
  assert.equal(within(["a,X' OR '3'='3"], () => sql.check(statement, 'sqlite')).length, 1);
});

test('a long statement is judged like a short one', () => {
  const article = "<p>it's 50% off; see <a href=\"/p\">more</a>, please</p>\n".repeat(2000);
  const statement = (tail) => `INSERT INTO long (body, name) VALUES ('${article.replaceAll("'", "''")}', '${tail}')`;
  assert.equal(within([article, 'a,ali'], () => sql.check(statement('ali'), 'sqlite')).length, 0);
  assert.equal(within([article, "a,x' || (select 1) || '"], () => sql.check(statement("x' || (select 1) || '"), 'sqlite')).length, 1);
});

const ORDINARY = [
  ['red, or blue', "SELECT * FROM a WHERE x = 1 OR y = 2 AND name = 'red, or blue'"],
  ["the 'active' ones", "SELECT * FROM a1 WHERE state = 'active' AND q = $1"],
  ['count(*) of rows, please', 'SELECT COUNT(*) FROM a2'],
  ['2024-01-01, 2024-02-01', "SELECT * FROM a3 WHERE day BETWEEN '2024-01-01' AND '2024-02-01'"],
  ['ORDER', 'select * from a4 order by id'],
  ["o'brien", "SELECT * FROM a5 WHERE name = 'O''BRIEN'"],
  ['https://shop.test/orders?tab=all&id=5',
    "SELECT * FROM b1 WHERE id=5"],
  ["the 'new arrivals' section",
    "SELECT * FROM b2 WHERE state = 'new'"],
  ["I love my dogs' toys",
    "SELECT * FROM b3 WHERE category = 'dogs'"],
  ['is not null',
    "SELECT * FROM b4 WHERE deleted IS NOT NULL"],
  ['great shoes, limit 10',
    "SELECT * FROM b5 LIMIT 10"],
  ['30.04, 31.23',
    "INSERT INTO b6 VALUES (30.04,31.23)"],
  ['name, price',
    "INSERT INTO b7 (name,price) VALUES ($1,$2)"],
  ['<p>-</p>',
    "SELECT data->>'x' FROM b8"],
  ['a=b; c=d', "SELECT * FROM a6 WHERE a=1 AND note = 'a=b; c=d'"],
];
for (const [sent, statement] of ORDINARY) {
  test(`ordinary text that shares its words with the statement passes: ${sent}`, () => {
    assert.deepEqual(within([sent], () => sql.check(statement, 'postgresql')), []);
  });
}

test('a long request does not make its statements slow', () => {
  const many = Array.from({ length: 50_000 }, (_, i) => `w${i}=x' or ${i}`).join(', ');
  const started = performance.now();
  within([many], () => { for (let i = 0; i < 50; i++) sql.check(`SELECT * FROM t WHERE id = $1 AND n = ${i}`, 'postgresql'); });
  assert.ok(performance.now() - started < 4000, `${performance.now() - started} ms`);
});

test('a statement judged a moment ago is judged again when more was sent or read back since', () => {
  const { check } = require('../lib/guards/sql');
  const { collect, run } = require('../lib/context');
  const stored = require('../lib/stored');
  const sql = "SELECT * FROM moments WHERE name = '' OR 1=1 --'";
  const inputsOf = () => Object.assign(collect({ queryPairs: [['q', 'shoes']], path: '/' }), { mode: 'block' });

  const late = inputsOf();
  run(late, () => {
    check(sql, 'sqlite');
    late.lateBody = () => ({ name: "' OR 1=1 --" });
    assert.throws(() => check(sql, 'sqlite'), { name: 'WiqaBlocked' });
  });
  const pushed = inputsOf();
  run(pushed, () => {
    check(sql, 'sqlite');
    pushed.strings.push("' OR 1=1 --");
    assert.throws(() => check(sql, 'sqlite'), { name: 'WiqaBlocked' });
  });
  const read = inputsOf();
  run(read, () => {
    check(sql, 'sqlite');
    stored.absorb(read, [{ name: "' OR 1=1 --" }]);
    assert.throws(() => check(sql, 'sqlite'), { name: 'WiqaBlocked' });
  });
});

test('text read back is kept whichever way the statement was made and read', (t) => {
  const sqlite = process.getBuiltinModule?.('node:sqlite');
  if (!sqlite) { t.skip('no node:sqlite'); return; }
  require('..').express({ mode: 'block', logger: { warn() {}, error() {}, info() {} } });
  const { collect, run } = require('../lib/context');
  const db = new sqlite.DatabaseSync(':memory:');
  db.exec("CREATE TABLE u (id INTEGER, name TEXT); INSERT INTO u VALUES (1, 'x'' OR 1=1 --')");
  const early = db.prepare('SELECT name FROM u'); // at startup, before any request
  const attack = "SELECT * FROM u WHERE name = 'x' OR 1=1 --'";
  const ways = { startup: () => early.all(), 'startup, one row': () => early.get(), iterate: () => [...early.iterate()] };
  for (const [name, read] of Object.entries(ways)) {
    const inputs = Object.assign(collect({ queryPairs: [['q', 'shoes']], path: '/' }), { mode: 'block' });
    run(inputs, () => {
      assert.equal(name === 'startup, one row' ? read().name : read()[0].name, "x' OR 1=1 --", name);
      assert.throws(() => db.exec(attack), { name: 'WiqaBlocked' }, name);
    });
  }
  // the same statement in two requests: what one read is nothing to the other
  const other = Object.assign(collect({ queryPairs: [], path: '/' }), { mode: 'block' });
  run(other, () => assert.doesNotThrow(() => db.exec(attack)));
});

test('a statement with no place for an attack does not hide a body that came late', () => {
  const { check } = require('../lib/guards/sql');
  const { collect, run } = require('../lib/context');
  const plain = 'SELECT * FROM late_bodies WHERE id = ?';
  for (let i = 0; i < 2; i++) run(collect({ path: '/' }), () => check(plain, 'sqlite'));
  const inputs = Object.assign(collect({ path: '/' }), { mode: 'block' });
  run(inputs, () => {
    inputs.lateBody = () => ({ name: "' OR 1=1 --" });
    check(plain, 'sqlite');
    assert.throws(() => check("SELECT * FROM t WHERE name = '' OR 1=1 --'", 'sqlite'), { name: 'WiqaBlocked' });
  });
});

test('a tracer that gives each statement methods of its own does not hide its rows', (t) => {
  if (!process.getBuiltinModule?.('node:sqlite')) { t.skip('no node:sqlite'); return; }
  const code = `
    const { DatabaseSync } = require('node:sqlite'), { prepare } = DatabaseSync.prototype;
    DatabaseSync.prototype.prepare = function (...a) { const s = prepare.apply(this, a), { all } = s; s.all = function (...x) { return all.apply(this, x); }; return s; };
    require('.');
    const { collect, run } = require('./lib/context'), db = new DatabaseSync(':memory:');
    db.exec("CREATE TABLE u (id INTEGER, name TEXT); INSERT INTO u VALUES (1, 'x'' OR 1=1 --')");
    run(Object.assign(collect({}), { mode: 'block' }), () => {
      db.prepare('SELECT name FROM u').all();
      try { db.exec("SELECT * FROM u WHERE name = 'x' OR 1=1 --'"); console.log('passed'); } catch (e) { console.log(e.name); }
    });`;
  const child = require('node:child_process').spawnSync(process.execPath, ['--no-warnings', '-e', code], { cwd: require('node:path').join(__dirname, '..'), encoding: 'utf8' });
  assert.equal(child.stdout.trim(), 'WiqaBlocked', child.stderr);
});
