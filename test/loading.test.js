'use strict';
// Load order: wiqa before or after the libraries (CommonJS and ES modules), installed twice, two copies in one process.
// Each case is a child process running the same app (test/fixtures/loading): with Wiqa it must answer as without it,
// no hook may sit on another hook, and in block mode an attack is still refused. Servers (pg, mysql2, mongodb) need WIQA_DATABASES=1.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const wiqa = require('..');

const root = path.resolve(__dirname, '..');
const fixtures = path.join(__dirname, 'fixtures', 'loading');
const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'wiqa-loading-'));
const dir = path.join(folder, 'data');
fs.mkdirSync(path.join(dir, 'files'), { recursive: true });
fs.writeFileSync(path.join(dir, 'files', 'alice.txt'), 'alice file');
fs.writeFileSync(path.join(dir, 'secret.txt'), 'the secret');
const copy = path.join(folder, 'second-wiqa');
for (const part of ['index.js', 'package.json', 'lib', 'wasm']) fs.cpSync(path.join(root, part), path.join(copy, part), { recursive: true });
test.after(() => fs.rmSync(folder, { recursive: true, force: true }));

function child(system, order, mode, { cwd = root, file = `child.${system === 'esm' ? 'mjs' : 'cjs'}`, env = {} } = {}) {
  const done = spawnSync(process.execPath, [path.join(fixtures, file)], {
    cwd, encoding: 'utf8', timeout: 90_000,
    env: { ...process.env, ORDER: order, MODE: mode, WIQA_ROOT: root, WIQA_COPY: copy, WIQA_DIR: dir, ...env },
  });
  const line = done.stdout.split('\n').find((l) => l.startsWith('RESULT '));
  assert.ok(line, `${system} ${order} ${mode} did not finish (exit ${done.status}): ${done.stderr.slice(0, 1500)}`);
  return JSON.parse(line.slice('RESULT '.length));
}

// connecting to your own host is the same call whoever chose the host: only Wiqa tells them apart
const ALIKE = new Set(['fetch', 'http.get']);
const without = {};
const baseline = (system) => (without[system] ??= child(system, 'off', 'off'));
const answer = (r) => ({ status: r?.status, body: r?.body });

// order: wiqa and the libraries loaded this way (copies: a second copy of wiqa; copies3: the second one loads first); covered: the app's calls go through the hooks
const ORDERS = [
  ['before', true], ['after', true], ['after-fn', false], ['twice', true], ['copies', true], ['copies3', true],
];

for (const system of ['cjs', 'esm']) {
  test(`${system}: the attacks of the app really work without wiqa`, () => {
    const off = baseline(system).results;
    for (const [name, r] of Object.entries(off)) {
      if (!r.attack || ALIKE.has(name)) continue;
      assert.notDeepEqual(answer(r.attack), answer(r.safe), `${name}: the attack and the harmless input answer alike`);
    }
    assert.ok(Object.keys(off).length >= 14);
  });

  for (const [order, covered] of ORDERS) {
    test(`${system}, ${order}: monitor answers as without wiqa, hooks are not doubled`, () => {
      const off = baseline(system);
      const on = child(system, order, 'monitor');
      for (const [name, r] of Object.entries(on.results)) {
        assert.deepEqual(answer(r.safe), answer(off.results[name].safe), `${name}: harmless input`);
        assert.equal(r.safeWarned, 0, `${name}: a harmless input was reported`);
        if (r.attack) {
          assert.deepEqual(answer(r.attack), answer(off.results[name].attack), `${name}: monitor changed the answer`);
          if (covered) assert.ok(r.attackWarned >= 1, `${name}: the attack was not reported`);
        }
      }
      for (const [name, n] of Object.entries(on.depths)) assert.ok(n <= 1, `${name} is hooked ${n} times`);
      assert.ok(Object.values(on.depths).some((n) => n === 1), 'nothing was hooked');
      assert.deepEqual(on.warnings.filter((w) => w === 'WIQA_FAULT'), []);
    });

    test(`${system}, ${order}: block refuses the attack and answers the harmless input as without wiqa`, () => {
      const off = baseline(system);
      const on = child(system, order, 'block');
      for (const [name, r] of Object.entries(on.results)) {
        assert.deepEqual(answer(r.safe), answer(off.results[name].safe), `${name}: harmless input`);
        if (!r.attack) continue;
        if (covered) {
          assert.equal(r.attack.status, 403, `${name}: not refused (${r.attack.body})`);
          assert.match(r.attack.body, /blocked_by_wiqa/);
        } else {
          // a function the app took before wiqa came is not hooked (README: require wiqa first); it must still work
          assert.ok(r.attack.status === 403 || r.attack.body === off.results[name].attack.body, `${name}: ${r.attack.body}`);
        }
      }
      for (const [name, n] of Object.entries(on.depths)) assert.ok(n <= 1, `${name} is hooked ${n} times`);
      assert.deepEqual(on.warnings.filter((w) => w === 'WIQA_FAULT'), []);
    });
  }

  test(`${system}: a second copy of wiqa in the process, whose middleware the app uses, still refuses attacks`, () => {
    const on = child(system, 'copies2', 'block');
    const off = baseline(system);
    for (const [name, r] of Object.entries(on.results)) {
      assert.deepEqual(answer(r.safe), answer(off.results[name].safe), `${name}: harmless input`);
      if (r.attack) assert.equal(r.attack.status, 403, `${name}: ${r.attack.body}`);
    }
  });
}

test('installGuards() again hooks nothing again', () => {
  assert.deepEqual(wiqa.installGuards(), []);
  assert.deepEqual(wiqa.installGuards(), []);
});
