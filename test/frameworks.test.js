'use strict';
// Every framework, same app, same attacks: in block mode each attack gets the 403 and the harmless
// requests (Arabic text, parameters, a plain file, the app's own internal call) go through untouched.
const { describe, test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { start, FRAMEWORKS } = require('./servers');

const quiet = { warn() {}, error() {} };
const q = encodeURIComponent;

async function get(base, path, init) {
  const res = await fetch(base + path, init);
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* not JSON */ }
  return { status: res.status, json, text };
}
const post = (base, path, body) => get(base, path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });

for (const name of FRAMEWORKS) {
  describe(`${name} (block)`, () => {
    let server;
    const found = [];
    before(async () => { server = await start(name, { mode: 'block', logger: quiet, onFinding: (f) => found.push(f) }); });
    after(async () => server && server.close());

    const blocked = (r, kind) => {
      assert.equal(r.status, 403, r.text);
      assert.equal(r.json.error, 'blocked_by_wiqa');
      assert.equal(r.json.kind, kind);
      assert.match(r.json.reference, /^[0-9a-f]{8}$/);
    };

    test('ordinary Arabic search passes', async () => {
      const r = await get(server.url, `/search?name=${q('عبد الله')}`);
      assert.equal(r.status, 200, r.text);
      assert.deepEqual(r.json.ok, ['عبد الله']);
    });
    test('a bound parameter passes whatever was typed', async () => {
      const r = await get(server.url, `/safe?name=${q("' OR '1'='1")}`);
      assert.equal(r.status, 200, r.text);
      assert.deepEqual(r.json.ok, []);
    });
    test('SQL injection into SQLite is blocked', async () => blocked(await get(server.url, `/search?name=${q("' OR '1'='1")}`), 'sql-injection'));
    test('blocked even when the app swallows the error', async () => blocked(await get(server.url, `/caught?name=${q("x' UNION SELECT 1--")}`), 'sql-injection'));
    test('a plain host reaches the command', async () => {
      const r = await get(server.url, '/ping?host=example.com');
      assert.equal(r.status, 200, r.text);
    });
    test('command injection is blocked before it runs', async () => blocked(await get(server.url, `/ping?host=${q('8.8.8.8 && whoami')}`), 'command-injection'));
    test('a plain file name is served', async () => {
      const r = await get(server.url, '/file?name=hello.txt');
      assert.equal(r.status, 200, r.text);
      assert.equal(r.json.ok, 'hello from a safe file');
    });
    test('path traversal is blocked (through path.join)', async () => blocked(await get(server.url, `/file?name=${q('../../package.json')}`), 'path-traversal'));
    test('SSRF to cloud metadata is blocked before connecting', async () => {
      blocked(await get(server.url, `/fetch?url=${q('http://169.254.169.254/latest/meta-data/')}`), 'ssrf');
    });
    test('SSRF by a decimal spelling of a loopback address is blocked', async () => {
      const port = new URL(server.url).port;
      blocked(await get(server.url, `/fetch?url=${q(`http://2130706434:${port}/health`)}`), 'ssrf'); // 127.0.0.2
    });
    test("the app's own internal call is not SSRF", async () => {
      const r = await get(server.url, '/internal');
      assert.equal(r.status, 200, r.text);
      assert.equal(r.json.ok, 200);
    });
    test('XSS in the query is blocked at the door', async () => blocked(await get(server.url, `/search?name=${q('<img src=x onerror=alert(1)>')}`), 'xss'));
    test('ReDoS pattern is blocked at the door', async () => blocked(await get(server.url, `/search?name=${q('(a+)+$')}`), 'regex-dos'));
    test('Mongo operator in the query string is blocked', async () => blocked(await get(server.url, `/safe?name[$ne]=x`), 'nosql-operator'));
    if (name !== 'http') { // plain http: wiqa does not read the body itself
      test('Mongo operator in a JSON body is blocked', async () => blocked(await post(server.url, '/login', { username: 'ali', password: { $ne: '' } }), 'nosql-operator'));
      test('a normal JSON login passes', async () => {
        const r = await post(server.url, '/login', { username: 'ali', password: 'pw' });
        assert.ok(r.status === 200 || r.status === 201, r.text);
        assert.equal(r.json.ok, true);
      });
    }
    test('findings never carry the raw value', () => {
      for (const f of found) assert.doesNotMatch(JSON.stringify(f), /OR '1'='1|whoami|onerror|package\.json/);
    });
  });
}

describe('monitor mode (express): nothing is blocked, everything is reported', () => {
  let server;
  const found = [];
  before(async () => { server = await start('express', { mode: 'monitor', logger: quiet, onFinding: (f) => found.push(f) }); });
  after(async () => server && server.close());

  test('SQL injection is reported and the request still runs', async () => {
    const r = await get(server.url, `/search?name=${q("' OR '1'='1")}`);
    assert.equal(r.status, 200);
    assert.deepEqual(r.json.ok.sort(), ['ali', 'عبد الله'].sort()); // the injection worked: monitor only watches
    assert.ok(found.some((f) => f.kind === 'sql-injection' && f.location === 'sql.sqlite'));
  });
  test('an operator that reached the Mongo query is reported as a real injection', async () => {
    const r = await post(server.url, '/login', { username: 'ali', password: { $ne: '' } });
    assert.equal(r.status, 200);
    assert.ok(found.some((f) => f.kind === 'nosql-operator'));
    assert.ok(found.some((f) => f.kind === 'nosql-injection' && f.location === 'mongo.users.findOne'));
  });
});
