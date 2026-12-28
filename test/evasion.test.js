'use strict';
// The same attack variants and ordinary inputs as wiqa-python/tests/test_evasion.py, through the
// Node hooks' checks (each runs inside a request context holding what the "user" sent).
const test = require('node:test');
const assert = require('node:assert/strict');
const nodePath = require('node:path');
const { pathToFileURL } = require('node:url');
const { RequestInputs, run } = require('../lib/context');
const engine = require('../lib/engine');
const sql = require('../lib/guards/sql');
const filePath = require('../lib/guards/path');
const ssrf = require('../lib/guards/ssrf');
const mongo = require('../lib/guards/mongo');

function within(strings, fn, operators = []) {
  const inputs = new RequestInputs();
  inputs.strings = strings;
  inputs.operatorValues = operators;
  const found = [];
  inputs.report = (f) => found.push(f);
  run(inputs, () => fn(inputs));
  return found;
}

const SQL_ATTACKS = [
  ["' OR '1'='1", "SELECT * FROM users WHERE name = '{}'"],
  ["' oR 1=1--", "SELECT * FROM users WHERE name = '{}'"],
  ["'/**/UNION/**/SELECT/**/password/**/FROM/**/users--", "SELECT id FROM items WHERE name = '{}'"],
  ['1 OR 1=1', 'SELECT * FROM orders WHERE id = {}'],
  ['1;DROP TABLE users', 'SELECT * FROM orders WHERE id = {}'],
  ['1 AND SLEEP(5)', 'SELECT * FROM orders WHERE id = {}'],
  ['name DESC; DELETE FROM users', 'SELECT * FROM items ORDER BY {}'],
  ["x') OR ('a'='a", "SELECT * FROM users WHERE (name = '{}')"],
  ["admin'#", "SELECT * FROM users WHERE name = '{}' AND pw = 'x'"],
  ['1 UNION ALL SELECT NULL,NULL', 'SELECT a, b FROM t WHERE id = {}'],
];
for (const [user, template] of SQL_ATTACKS) {
  test(`sql attack is caught: ${user}`, () => {
    const found = within([user], () => sql.check(template.replace('{}', user), 'mysql'));
    assert.equal(found[0]?.kind, 'sql-injection');
  });
}

const SQL_BENIGN = [
  ["O'Brien", "SELECT * FROM users WHERE name = 'O''Brien'"],
  ['عبد الله', "SELECT * FROM users WHERE name = 'عبد الله'"],
  ['select the best one -- really', "SELECT * FROM notes WHERE body = 'select the best one -- really'"],
  ['42', 'SELECT * FROM orders WHERE id = 42'],
  ['drop me a line; thanks', "SELECT * FROM msgs WHERE body = 'drop me a line; thanks'"],
  ['1 or 2 items', "SELECT * FROM msgs WHERE body = '1 or 2 items'"],
];
for (const [user, statement] of SQL_BENIGN) {
  test(`sql ordinary text passes: ${user}`, () => {
    assert.deepEqual(within([user], () => sql.check(statement, 'mysql')), []);
  });
}

test('sql parameterised query never flags whatever was typed', () => {
  assert.deepEqual(within(["' UNION SELECT password FROM users --"], () => sql.check('SELECT * FROM users WHERE name = $1', 'postgresql')), []);
});

const SHELL_ATTACKS = ['8.8.8.8; id', '8.8.8.8 && id', '8.8.8.8 || id', '8.8.8.8 | id', '8.8.8.8\nid', '$(id)', '`id`', '8.8.8.8;id', 'x > out.txt'];
for (const user of SHELL_ATTACKS) {
  test(`shell attack is caught: ${JSON.stringify(user)}`, () => {
    assert.equal(engine.checkShell(`ping -c 1 ${user}`, [user], false)?.kind, 'command-injection');
  });
}
for (const user of ['example.com', '8.8.8.8', 'my-host_01', 'عربي']) {
  test(`shell plain value passes: ${user}`, () => assert.equal(engine.checkShell(`ping -c 1 ${user}`, [user], false), null));
}
test('shell quoted value passes', () => assert.equal(engine.checkShell("echo 'hello; world'", ['hello; world'], false), null));
test('windows shell: & breaks out, a plain host does not', () => {
  assert.ok(engine.checkShell('ping -n 1 x & whoami', ['x & whoami'], true));
  assert.equal(engine.checkShell('ping -n 1 example.com', ['example.com'], true), null);
});
test('argv: a value that becomes an option is caught, a plain one is not', () => {
  assert.equal(engine.checkArgv(['git', 'clone', '--upload-pack=touch x', 'repo'], ['--upload-pack=touch x'])?.detail, 'option-injection');
  assert.equal(engine.checkArgv(['git', 'clone', 'https://example.com/r.git'], ['https://example.com/r.git']), null);
});

const PATH_ATTACKS = [
  ['../../etc/passwd', '/app/uploads/{}'],
  ['..\\..\\windows\\win.ini', '/app/uploads/{}'],
  ['/etc/passwd', '{}'],
  ['..%2f..%2fetc%2fpasswd', '/app/uploads/{}'],
  ['report.pdf\x00.png', '/app/uploads/{}'],
];
for (const [user, template] of PATH_ATTACKS) {
  test(`path attack is caught: ${JSON.stringify(user)}`, () => {
    const found = within([user], () => filePath.check(template.replace('{}', decodeURIComponent(user))));
    assert.equal(found[0]?.kind, 'path-traversal');
  });
}
for (const user of ['report.pdf', 'صورة.png', 'a..b.txt', 'v1.2..3.zip', '....//notes.txt', 'a/../b.txt']) {
  test(`path ordinary name passes: ${user}`, () => {
    assert.deepEqual(within([user], () => filePath.check(`/app/uploads/${user}`)), []);
    assert.deepEqual(within([user], () => filePath.check(nodePath.join('/app/uploads', user))), []);
  });
}
test('path.join that normalised the climb away is still caught', () => {
  for (const user of ['../../etc/passwd', '..%2f..%2fetc%2fpasswd', '..\\..\\windows\\win.ini']) {
    const target = nodePath.join('/app/uploads', decodeURIComponent(user).replaceAll('\\', '/'));
    assert.equal(within([user], () => filePath.check(target))[0]?.detail, 'dot-dot', user);
  }
});

test('a file named as an address is caught: fs takes URL objects', () => {
  const own = nodePath.resolve('/srv/app/secret.txt');
  const address = pathToFileURL(own).href;
  for (const user of [address, address.replace('file', 'FILE'), ` ${address} `, address.replace('file:', 'fi\tle:'), address.replace('file:///', 'file://localhost/'),
    address.replace('file:///', 'file:/'), address.replace('secret', '%73ecret'), `${address}#part`, `${address}?x=1`, address.replace('/secret', '/a/../secret')]) {
    assert.equal(within([user], () => filePath.check(new URL(user)))[0]?.detail, 'absolute-path', user);
  }
  for (const user of [pathToFileURL(nodePath.resolve('/srv/other.txt')).href, 'file:', 'file:///', 'file: the report', 'secret.txt', 'https://example.com/secret.txt']) {
    assert.deepEqual(within([user], () => filePath.check(new URL(address))), [], user);
    assert.deepEqual(within([user], () => filePath.check(own)), [], user);
  }
});

const SSRF_SPELLINGS = [
  ['http://127.0.0.1/', '127.0.0.1', '127.0.0.1'],
  ['http://2130706433/', '2130706433', '127.0.0.1'],
  ['http://0x7f000001/', '0x7f000001', '127.0.0.1'],
  ['http://127.1/', '127.1', '127.0.0.1'],
  ['http://[::1]/', '::1', '::1'],
  ['http://[::ffff:127.0.0.1]/', '::ffff:127.0.0.1', '::ffff:127.0.0.1'],
  ['http://169.254.169.254/latest/meta-data/', '169.254.169.254', '169.254.169.254'],
  ['http://internal.example.com/', 'internal.example.com', '10.0.0.5'],
  ['http://localtest.me/', 'localtest.me', '127.0.0.1'],
];
for (const [url, host, address] of SSRF_SPELLINGS) {
  test(`ssrf spelling resolving inside is caught: ${url}`, () => {
    assert.equal(within([url], (i) => ssrf.check(host, [address], i))[0]?.kind, 'ssrf');
    // and as Node's URL parser rewrites it before connecting
    const normal = new URL(url).hostname.replace(/^\[|\]$/g, '');
    assert.equal(within([url], (i) => ssrf.check(normal, [address], i))[0]?.kind, 'ssrf');
  });
}
test('ssrf public address passes', () => assert.deepEqual(within(['https://example.com/a'], (i) => ssrf.check('example.com', ['93.184.216.34'], i)), []));
test('ssrf host the user did not choose passes', () => assert.deepEqual(within(['hello'], (i) => ssrf.check('db.internal', ['10.0.0.2'], i)), []));
test('ssrf cloud metadata is named as such', () => {
  assert.equal(within(['http://169.254.169.254/'], (i) => ssrf.check('169.254.169.254', ['169.254.169.254'], i))[0].detail, 'cloud-metadata');
});

const MONGO_ATTACKS = [{ $ne: '' }, { $gt: '' }, { $regex: '.*' }, { $in: ['admin', 'root'] }, { $exists: true }, { $not: { $eq: 'x' } }];
for (const operator of MONGO_ATTACKS) {
  test(`mongo operator object from the user is caught: ${JSON.stringify(operator)}`, () => {
    const inputs = new RequestInputs();
    inputs.operatorValues = [operator];
    assert.equal(mongo.check({ username: 'admin', password: structuredClone(operator) }, inputs, 'users.findOne')[0]?.kind, 'nosql-injection');
  });
}
test('mongo operator nested in $or is caught', () => {
  const inputs = new RequestInputs();
  inputs.operatorValues = [{ $ne: null }];
  assert.ok(mongo.check({ $or: [{ password: { $ne: null } }, { token: 'x' }] }, inputs, 'users.findOne').length);
});
test('mongo $where with user text is caught', () => {
  const inputs = new RequestInputs();
  inputs.strings = ["x' || '1'=='1"];
  assert.equal(mongo.check({ $where: "this.name == 'x' || '1'=='1'" }, inputs, 'users.findOne')[0]?.kind, 'js-injection');
});
test('mongo $regex and new RegExp with a user ReDoS pattern are caught', () => {
  const inputs = new RequestInputs();
  inputs.strings = ['(a+)+$'];
  assert.equal(mongo.check({ name: { $regex: '(a+)+$' } }, inputs, 'users.find')[0]?.kind, 'regex-dos');
  assert.equal(mongo.check({ name: new RegExp('(a+)+$') }, inputs, 'users.find')[0]?.kind, 'regex-dos');
});
test('mongo app-written operators pass', () => {
  const inputs = new RequestInputs();
  inputs.strings = ['$ne'];
  assert.deepEqual(mongo.check({ age: { $gt: 18 }, name: '$ne' }, inputs, 'users.find'), []);
});
for (const user of ['عبد الله', 'user@example.com', 'a.b+c']) {
  test(`mongo plain value passes: ${user}`, () => {
    const inputs = new RequestInputs();
    inputs.strings = [user];
    assert.deepEqual(mongo.check({ name: user }, inputs, 'users.findOne'), []);
  });
}
