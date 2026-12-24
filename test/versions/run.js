'use strict';
// The libraries Wiqa hooks, in their oldest reasonable and their newest versions, each installed in a temp folder and run
// through one small scenario in off, monitor and block mode. Not part of npm test: it installs from the npm registry and needs
// the servers of tests.yml (MySQL, PostgreSQL, MongoDB) for the drivers.
//   node test/versions/run.js              all of them
//   node test/versions/run.js pg mysql2    some
// Every answer without Wiqa must be the answer in monitor mode (an attack too) and in block mode (a harmless input), and in
// block mode an attack is refused. WIQA_VERSIONS=folder keeps the installs between runs.
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const root = path.resolve(__dirname, '..', '..');
const app = path.join(__dirname, 'app.js');
const work = process.env.WIQA_VERSIONS || path.join(os.tmpdir(), 'wiqa-versions');
const data = path.join(work, 'data'); // the files the scenarios read

// library: [versions as npm resolves them: the oldest reasonable one, then each major, then the newest], extra packages
const MATRIX = {
  express: [['4.17.1', '4', '5.0.0', '5']],
  fastify: [['4.0.0', '4', '5']],
  koa: [['2.13.0', '2', '3']],
  hono: [['4.0.0', '4', 'latest'], ['@hono/node-server@latest']],
  pg: [['8.3.0', '8', 'latest']], // before 8.0.3 pg hangs on Node 14 and later
  mysql2: [['3.0.0', '3', 'latest']],
  mongodb: [['5', '6', '7', '8']],
  multer: [['1', '2']],
  ejs: [['3.1.6', '3', 'latest']],
  handlebars: [['4.7.0', 'latest']],
  pug: [['2.0.4', '3']],
  nunjucks: [['3.2.0', 'latest']],
  lodash: [['4.17.21', 'latest']],
  jsonwebtoken: [['8', '9']],
  'js-yaml': [['3', '4']],
  'better-sqlite3': [['9', 'latest']],
};
// an attack that the version cannot make, so nothing to refuse (js-yaml 4 builds no functions)
const REFUSES = { 'js-yaml': (version) => Number(version.split('.')[0]) < 4 };
const MODES = ['off', 'monitor', 'block'];
const MINUTES = 60_000;

// one string: with a shell, arguments in a list are only joined (and Node warns)
const npm = (args, cwd) => spawnSync(`npm ${args.map((a) => `"${a}"`).join(' ')}`, { cwd, encoding: 'utf8', shell: true, timeout: 5 * MINUTES });

function resolve(lib, spec) {
  const out = npm(['view', `${lib}@${spec}`, 'version', '--json'], work);
  if (out.status !== 0 || !out.stdout.trim()) return null;
  const found = JSON.parse(out.stdout);
  return Array.isArray(found) ? found.at(-1) : found;
}

/** The folder of one version, installed once. Returns null with the reason when it cannot be installed. */
function install(lib, version, extra) {
  const dir = path.join(work, `${lib.replace('/', '_')}@${version}`);
  if (fs.existsSync(path.join(dir, 'node_modules', lib, 'package.json'))) return { dir };
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'package.json'), '{"name":"wiqa-version-case","version":"1.0.0","private":true}');
  const done = npm(['install', '--no-audit', '--no-fund', '--no-package-lock', '--loglevel=error', `${lib}@${version}`, ...extra], dir);
  if (done.status !== 0) return { error: `npm install failed: ${(done.stderr || '').trim().split('\n').slice(-3).join(' ').slice(0, 300)}` };
  return { dir };
}

function child(dir, lib, mode) {
  const done = spawnSync(process.execPath, [app], {
    cwd: dir, encoding: 'utf8', timeout: 1 * MINUTES,
    env: { ...process.env, LIB: lib, MODE: mode, WIQA_ROOT: root, WIQA_DIR: data, WIQA_DATABASES: '1' },
  });
  const line = (done.stdout || '').split('\n').find((l) => l.startsWith('RESULT '));
  if (!line) return { error: `no answer (exit ${done.status}): ${(done.stderr || '').trim().split('\n').slice(-4).join(' | ').slice(0, 400)}` };
  return JSON.parse(line.slice('RESULT '.length));
}

const answer = (r) => (r ? `${r.status} ${r.body}` : '-');

/** The problems of one version, as strings (none: it passes); null when the library does not run here at all. */
function compare(lib, version, runs) {
  if (Object.values(runs.off.results).some((r) => r.safe.status >= 500)) return null; // does not run here, with or without wiqa
  const problems = [];
  const off = runs.off.results;
  const refuses = REFUSES[lib] ? REFUSES[lib](version) : true;
  if (!Object.keys(off).length) return ['no scenario ran'];
  for (const mode of ['monitor', 'block']) {
    const on = runs[mode].results;
    for (const [name, base] of Object.entries(off)) {
      const r = on[name];
      if (!r) { problems.push(`${mode} ${name}: not run`); continue; }
      if (answer(r.safe) !== answer(base.safe)) problems.push(`${mode} ${name}: harmless input answers ${answer(r.safe)}, without wiqa ${answer(base.safe)}`);
      if (r.safeWarned) problems.push(`${mode} ${name}: a harmless input was reported`);
      if (!base.attack) continue;
      if (mode === 'monitor' && answer(r.attack) !== answer(base.attack)) problems.push(`monitor ${name}: the attack's answer changed: ${answer(r.attack)}, without wiqa ${answer(base.attack)}`);
      if (mode === 'monitor' && refuses && !r.attackWarned) problems.push(`monitor ${name}: the attack was not reported`);
      if (mode === 'block' && refuses && r.attack.status !== 403) problems.push(`block ${name}: the attack was not refused: ${answer(r.attack)}`);
      if (mode === 'block' && !refuses && answer(r.attack) !== answer(base.attack)) problems.push(`block ${name}: the answer changed: ${answer(r.attack)}`);
    }
  }
  return problems;
}

function main() {
  fs.mkdirSync(path.join(data, 'files'), { recursive: true });
  fs.writeFileSync(path.join(data, 'files', 'alice.txt'), 'alice file');
  fs.writeFileSync(path.join(data, 'secret.txt'), 'the secret');
  const wanted = process.argv.slice(2);
  const tally = { pass: 0, fail: 0, skipped: 0 };
  for (const [lib, [specs, extra = []]] of Object.entries(MATRIX)) {
    if (wanted.length && !wanted.includes(lib)) continue;
    const versions = [...new Set(specs.map((spec) => resolve(lib, spec) ?? `unpublished:${spec}`))];
    for (const version of versions) {
      const label = `${lib}@${version}`;
      if (version.startsWith('unpublished:')) { console.log(`SKIP ${lib}@${version.slice(12)}: not on npm`); tally.skipped += 1; continue; }
      const installed = install(lib, version, extra);
      if (installed.error) { console.log(`SKIP ${label}: ${installed.error}`); tally.skipped += 1; continue; }
      const runs = {};
      for (const mode of MODES) { runs[mode] = child(installed.dir, lib, mode); if (runs[mode].error) break; }
      const broken = MODES.find((mode) => runs[mode]?.error);
      const problems = broken ? [`${broken}: ${runs[broken].error}`] : compare(lib, version, runs);
      if (!problems) { tally.skipped += 1; console.log(`SKIP ${label}: it fails for a harmless input even without wiqa (not built for this Node?)`); continue; }
      const scenarios = broken ? 0 : Object.keys(runs.off.results).length;
      if (problems.length) { tally.fail += 1; console.log(`FAIL ${label}`); for (const p of problems) console.log(`     ${p}`); } else { tally.pass += 1; console.log(`PASS ${label} (${scenarios} scenarios x ${MODES.length} modes)`); }
    }
  }
  console.log(`versions: ${tally.pass} pass, ${tally.fail} fail, ${tally.skipped} skipped`);
  process.exitCode = tally.fail ? 1 : 0;
}

main();
