'use strict';
// Runs libraries' own test suites three times: without Wiqa, in monitor mode and in block mode. Every call counts as
// made during a request (preload.js). A test that passes without Wiqa and not with it is a fault of ours.
//   node test/upstream/run.js            all of them
//   node test/upstream/run.js mysql2     one (needs the MySQL server of tests.yml)
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const mocha = ['node_modules/mocha/bin/mocha.js', '--reporter', 'json', '--reporter-option', 'output=wiqa-results.json', '--exit', '--check-leaks'];
const mochaResults = (dir) => {
  const { passes } = JSON.parse(fs.readFileSync(path.join(dir, 'wiqa-results.json'), 'utf8'));
  return passes.map((t) => t.fullTitle);
};
const plain = (text) => text.replace(/\x1b\[[0-9;]*m/g, '');
const SUITES = {
  express: { repo: 'expressjs/express', args: [...mocha, '--require', 'test/support/env', 'test/', 'test/acceptance/'], passed: mochaResults },
  multer: { repo: 'expressjs/multer', args: [...mocha, 'test/'], passed: mochaResults },
  mysql2: {
    repo: 'sidorares/node-mysql2',
    // not test/global: those change the whole server, and every run after them would fail
    args: ['node_modules/poku/lib/bin/index.js', '--config=wiqa-poku.json', 'test/unit', 'test/integration'],
    before: (dir) => {
      fs.writeFileSync(path.join(dir, 'wiqa-poku.json'), JSON.stringify({ reporter: 'compact', timeout: 30_000, concurrency: 8 }));
      const login = `const c = require('./promise').createConnection({ host: '127.0.0.1', user: 'root', password: 'wiqa', allowPublicKeyRetrieval: true });
        c.then((c) => c.query('CREATE DATABASE IF NOT EXISTS wiqa').then(() => c.end()));`;
      spawnSync(process.execPath, ['-e', login], { cwd: dir, stdio: 'inherit' }); // the server remembers the password
    },
    env: { CI: '1', MYSQL_HOST: '127.0.0.1', MYSQL_USER: 'root', MYSQL_PASSWORD: 'wiqa', MYSQL_DATABASE: 'wiqa' },
    passed: (dir, output) => plain(output).split('\n').filter((l) => /^\s*PASS\s+test/.test(l)).map((l) => l.replace(/\s*›.*$/, '').trim()),
  },
};
const MINUTES = 60_000;

function prepare(name, repo) {
  const dir = path.join(process.env.WIQA_UPSTREAM || path.join(os.tmpdir(), 'wiqa-upstream'), name);
  const npm = (args) => spawnSync('npm', args, { cwd: dir, stdio: 'inherit', shell: true });
  if (!fs.existsSync(dir)) {
    spawnSync('git', ['clone', '-q', '--depth', '1', `https://github.com/${repo}`, dir], { stdio: 'inherit' });
    npm(['install', '--silent', '--ignore-scripts']);
  }
  const own = path.join(dir, 'node_modules', name); // so that wiqa finds the copy under test
  if (!fs.existsSync(own)) fs.symlinkSync(dir, own, 'junction');
  return dir;
}

function attempt(dir, suite, mode) {
  suite.before?.(dir);
  const env = { ...process.env, NODE_ENV: 'test', ...suite.env, WIQA_MODE: mode };
  if (mode !== 'off') env.NODE_OPTIONS = `--require ${path.join(__dirname, 'preload.js').replaceAll('\\', '/')}`;
  const done = spawnSync(process.execPath, suite.args, { cwd: dir, env, encoding: 'utf8', timeout: 15 * MINUTES, maxBuffer: 1e9 });
  return { passed: new Set(suite.passed(dir, done.stdout)), faults: (done.stderr.match(/WIQA_FAULT/g) || []).length };
}

let bad = 0;
for (const name of process.argv.length > 2 ? process.argv.slice(2) : Object.keys(SUITES)) {
  const dir = prepare(name, SUITES[name].repo);
  const alone = attempt(dir, SUITES[name], 'off').passed;
  if (!alone.size) { bad += 1; console.log(`${name}: its suite did not run`); continue; }
  for (const mode of ['monitor', 'block']) {
    let { passed, faults } = attempt(dir, SUITES[name], mode);
    let lost = [...alone].filter((test) => !passed.has(test));
    if (lost.length) { // a flaky test passes the second time, a broken one does not
      const again = attempt(dir, SUITES[name], mode);
      lost = lost.filter((test) => !again.passed.has(test));
      faults += again.faults;
    }
    console.log(`${name} ${mode}: ${alone.size - lost.length} of ${alone.size} pass, ${faults} faults`);
    for (const test of lost) console.log(`  lost: ${test}`);
    bad += lost.length + faults;
  }
}
process.exitCode = bad ? 1 : 0;
