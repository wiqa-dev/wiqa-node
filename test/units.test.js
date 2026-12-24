'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const wiqa = require('..');
const engine = require('../lib/engine');
const { BanList } = require('../lib/ban');
const { Engine } = require('../lib/core');

const quiet = { warn() {}, error() {} };

test('the WebAssembly bridge carries Arabic and long text both ways', () => {
  const user = "عبد الله' OR 1=1 -- ".repeat(50);
  const f = engine.checkSql(`SELECT * FROM t WHERE a = '${user}'`, [user], 'sqlite');
  assert.equal(f.kind, 'sql-injection');
  assert.deepEqual(engine.userHosts(['http://مثال.example.com/x']), ['مثال.example.com']);
  assert.equal(engine.classify('10.1.2.3'), 'private-network');
  assert.equal(engine.classify('8.8.8.8'), null);
});

test('many calls do not leak engine memory', () => {
  for (let i = 0; i < 20_000; i += 1) engine.checkSql(`SELECT ${i} WHERE a = 'x' OR 1=1`, ["x' OR 1=1"], 'sqlite');
  const before = process.memoryUsage().arrayBuffers;
  for (let i = 0; i < 20_000; i += 1) engine.checkSql(`SELECT ${i} WHERE a = 'x' OR 1=1`, ["x' OR 1=1"], 'sqlite');
  assert.ok(process.memoryUsage().arrayBuffers - before < 2_000_000);
});

test('request scan: operator keys, bracket keys, ReDoS and XSS, with locations and no raw values', () => {
  const found = wiqa.scanJson({ user: { password: { $ne: '' } }, q: '(a+)+', bio: '<script>x</script>', ok: 'مرحبا <3' });
  assert.deepEqual(found.map((f) => [f.kind, f.location, f.detail]), [
    ['nosql-operator', 'body.user.password', '$ne'],
    ['regex-dos', 'body.q', 'nested-quantifier'],
    ['xss', 'body.bio', 'script-markup'],
  ]);
  assert.deepEqual(wiqa.scanQuery([['password[$ne]', 'x'], ['$where', '1']]).map((f) => f.location), ['query.password', 'query.$where']);
  assert.deepEqual(wiqa.scanQuery([['q', 'عربي عادي'], ['n', 'a < b'], ['t', 'time: 10:30']]), []);
});

test('explain gives Arabic and English text and a Node fix for every kind', () => {
  for (const kind of ['nosql-operator', 'regex-dos', 'xss', 'nosql-injection', 'js-injection', 'sql-injection', 'command-injection', 'path-traversal', 'ssrf']) {
    const text = wiqa.explain({ kind, location: 'query.x', detail: 'd' });
    assert.ok(text.ar && text.en && text.fix_ar, kind);
  }
});

test('bans: N attacks from one address bans it; loopback is never banned', () => {
  let now = 0;
  const bans = new BanList(3, 1, () => now);
  assert.equal(bans.strike('203.0.113.9'), false);
  assert.equal(bans.strike('203.0.113.9'), false);
  assert.equal(bans.strike('203.0.113.9'), true);
  assert.ok(bans.remaining('203.0.113.9') > 59);
  now = 61;
  assert.equal(bans.remaining('203.0.113.9'), 0);
  for (let i = 0; i < 5; i += 1) assert.equal(bans.strike('127.0.0.1'), false);
});

test('client address: taken from the trusted end of X-Forwarded-For', () => {
  const e = new Engine({ logger: quiet, clientIpHeader: 'X-Forwarded-For', trustedProxies: 1 });
  assert.equal(e.clientIp({ 'x-forwarded-for': '1.1.1.1, 203.0.113.7' }, '10.0.0.1'), '203.0.113.7');
  assert.equal(e.clientIp({ 'x-forwarded-for': 'junk' }, '10.0.0.1'), '10.0.0.1');
});

test('banned clients get 403 with Retry-After in block mode', () => {
  const e = new Engine({ mode: 'block', logger: quiet, banAfter: 2, clientIpHeader: 'x-real-ip' });
  const facts = { path: '/x', headers: { 'x-real-ip': '198.51.100.4' }, queryPairs: [['q', '<script>1</script>']] };
  assert.equal(e.begin(facts).response.status, 403);
  assert.equal(e.begin(facts).response.status, 403);
  const banned = e.begin({ ...facts, queryPairs: [] }).response;
  assert.equal(JSON.parse(banned.body).error, 'banned_by_wiqa');
  assert.ok(Number(banned.headers['retry-after']) > 0);
});

test('events file: one JSON line per finding, same fields as the Python library', () => {
  const file = path.join(os.tmpdir(), `wiqa-events-${process.pid}.jsonl`);
  try {
    const e = new Engine({ mode: 'block', logger: quiet, eventsFile: file });
    e.begin({ path: '/search', headers: {}, peer: '203.0.113.5', queryPairs: [['q', '(a+)+']] });
    const event = JSON.parse(fs.readFileSync(file, 'utf8').trim());
    assert.deepEqual(Object.keys(event), ['time', 'action', 'kind', 'detail', 'path', 'ip', 'ref']);
    assert.equal(event.action, 'blocked');
    assert.equal(event.kind, 'regex-dos');
    assert.match(event.time, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00$/);
  } finally {
    fs.rmSync(file, { force: true });
  }
});

test('log line is in Arabic with the fix, and carries no raw value', () => {
  const lines = [];
  const e = new Engine({ logger: { warn: (l) => lines.push(l), error() {} } });
  e.begin({ path: '/p', headers: {}, peer: '203.0.113.5', queryPairs: [['q', '<script>steal()</script>']] });
  assert.match(lines[0], /^wiqa monitor xss \/p query\.q op=script-markup ip=203\.0\.113\.5 ref=[0-9a-f]{8} \| .*الحل: /);
  assert.doesNotMatch(lines[0], /steal/);
});

test('a bad mode is refused', () => assert.throws(() => new Engine({ mode: 'blok' }), /mode must be one of/));

test('outside a request every hook does nothing', () => {
  // the test runner itself reads files, spawns and connects with no request context
  assert.equal(fs.readFileSync(path.join(__dirname, 'fixtures', 'files', 'hello.txt'), 'utf8').trim(), 'hello from a safe file');
});

test('exec imported before wiqa is still guarded (ChildProcess#spawn)', () => {
  const script = `
    const { exec } = require('node:child_process');
    const wiqa = require(${JSON.stringify(path.join(__dirname, '..'))});
    const { RequestInputs, run } = require(${JSON.stringify(path.join(__dirname, '..', 'lib', 'context'))});
    const inputs = new RequestInputs(); inputs.mode = 'block'; inputs.strings = ['x && whoami'];
    run(inputs, () => {
      try { exec('"' + process.execPath + '" -e 0 x && whoami'); console.log('ran'); }
      catch (e) { console.log(e.name, e.finding.kind); }
    });`;
  const out = execFileSync(process.execPath, ['-e', script], { encoding: 'utf8' }).trim();
  assert.equal(out, 'WiqaBlocked command-injection');
});

test('bans in a file hold in another process and after a restart; a damaged file is survived', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const { BansFile } = require('../lib/ban');
  const file = path.join(fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'wiqa-')), 'bans');
  const list = (at = file) => new BanList(2, 15, undefined, new BansFile(at, { error() {} }));
  const [first, second] = [list(), list()];
  assert.equal(second.remaining('203.0.113.7'), 0);
  first.strike('203.0.113.7');
  assert.equal(first.strike('203.0.113.7'), true);
  second.file.next = 0; // a second later
  for (const other of [second, list()]) assert.ok(other.remaining('203.0.113.7') > 890);
  const until = Math.round(Date.now() / 1000) + 600;
  fs.writeFileSync(file, `nonsense\n\n${until} not-an-ip\n1 203.0.113.1\n${until} 127.0.0.1\n${until}.0 203.0.113.2\n${until} 203.0.113.3`);
  const damaged = list();
  assert.deepEqual([1, 2, 3].map((n) => damaged.remaining(`203.0.113.${n}`) > 0), [false, true, false]);
  const missing = list(path.join(file, 'no', 'such'));
  missing.strike('203.0.113.9');
  assert.equal(missing.strike('203.0.113.9'), true);
  assert.ok(missing.remaining('203.0.113.9') > 0);
});
