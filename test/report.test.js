'use strict';
// The monthly report: counts, escaping, the command line, and the file the middleware really writes.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { summarize, render, main } = require('../lib/report');

const BIN = path.join(__dirname, '..', 'bin', 'wiqa.js');
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'wiqa-report-'));
const sink = () => { const s = { text: '', write(chunk) { s.text += chunk; } }; return s; };

const EVENTS = [
  { time: '2026-12-01T09:00:00+00:00', action: 'blocked', kind: 'sql-injection', path: '/login', ip: '10.0.0.1' },
  { time: '2026-12-01T09:01:00+00:00', action: 'blocked', kind: 'sql-injection', path: '/login', ip: '10.0.0.1' },
  { time: '2026-12-02T10:00:00+00:00', action: 'logged', kind: 'xss', path: '/search', ip: '10.0.0.2' },
  { time: '2026-12-03T10:00:00+00:00', action: 'logged', kind: 'brute-force', detail: 'login-locked', path: '/login', ip: '-' },
  { time: '2026-12-03T11:00:00+00:00', action: 'banned', kind: 'ban', path: '-', ip: '10.0.0.1' },
  { time: '2026-12-03T11:05:00+00:00', action: 'would-ban', kind: 'ban', path: '-', ip: '10.0.0.3' },
  { time: '2026-12-04T00:00:00+00:00', action: 'logged', kind: 'misconfig', path: '-', ip: '-' },
  { time: '2026-11-30T23:59:00+00:00', action: 'blocked', kind: 'ssrf', path: '/fetch', ip: '10.0.0.9' },
];

test('counts attempts, blocks, addresses and bans for the month only', () => {
  const s = summarize(EVENTS, '2026-12');
  assert.equal(s.attacks, 4);
  assert.equal(s.blocked, 3, 'two blocked plus one login lock');
  assert.equal(s.bans, 1, 'would-ban in monitor mode is not a ban');
  assert.equal(s.attackers.size, 2, 'a missing address is not counted');
  assert.deepEqual([...s.kinds.entries()], [['sql-injection', 2], ['xss', 1], ['brute-force', 1]]);
  assert.deepEqual([...s.weaknesses.keys()], ['misconfig'], 'weaknesses are listed apart from attacks');
  assert.equal(s.kinds.has('ssrf'), false, 'last month stays out');
});

test('the page is Arabic, escapes the site name and paths, and says so when the month is quiet', () => {
  const page = render(summarize([...EVENTS, { time: '2026-12-05T00:00:00Z', action: 'blocked', kind: 'xss', path: '/<img src=x>' }], '2026-12'), '<b>متجر</b>');
  assert.match(page, /<html lang="ar" dir="rtl">/);
  assert.match(page, /&lt;b&gt;متجر&lt;\/b&gt;/);
  assert.doesNotMatch(page, /<img src=x>/);
  assert.match(page, /حقن أوامر SQL/);
  assert.match(page, /شهر 12 \/ 2026/);
  const quiet = render(summarize(EVENTS, '2026-01'), 'x');
  assert.match(quiet, /مفيش ولا محاولة هجوم/);
});

test('npx wiqa report writes the page and skips lines that are not events', () => {
  const dir = tmp();
  const file = path.join(dir, 'events.jsonl');
  fs.writeFileSync(file, [...EVENTS.map((e) => JSON.stringify(e)), 'not json', '[1]', '{"kind":"xss"}', ''].join('\n'));
  const output = path.join(dir, 'report.html');
  const out = execFileSync(process.execPath, [BIN, 'report', file, '--month', '2026-12', '--site', 'KupeCut', '-o', output], { encoding: 'utf8' });
  assert.match(out, /4 attempts, 3 blocked/);
  assert.match(fs.readFileSync(output, 'utf8'), /KupeCut · شهر 12 \/ 2026/);
});

test('bad input gets a clear message and a non-zero exit, never a stack trace', async () => {
  const dir = tmp();
  const err = sink();
  assert.equal(await main([path.join(dir, 'missing.jsonl')], { out: sink(), err }), 2);
  assert.match(err.text, /no events file/);
  const file = path.join(dir, 'e.jsonl');
  fs.writeFileSync(file, '');
  const err2 = sink();
  assert.equal(await main([file, '--month', '2026-13'], { out: sink(), err: err2 }), 2);
  assert.match(err2.text, /--month must look like 2026-12/);
  const err3 = sink();
  assert.equal(await main([file, '--colour'], { out: sink(), err: err3 }), 2);
  assert.match(err3.text, /unknown option --colour/);
  assert.throws(() => execFileSync(process.execPath, [BIN, 'nonsense'], { stdio: 'pipe' }), (e) => e.status === 2);
});

test('the events file the middleware writes is read by the report', async () => {
  const express = require('express');
  const http = require('node:http');
  const wiqa = require('..');
  const dir = tmp();
  const eventsFile = path.join(dir, 'events.jsonl');
  const app = express();
  app.use(express.json());
  app.use(wiqa.express({ mode: 'block', eventsFile, logger: { warn() {}, error() {} } }));
  app.get('/search', (req, res) => res.json({ q: req.query.q }));
  const server = http.createServer(app).listen(0);
  try {
    const { port } = server.address();
    const res = await fetch(`http://127.0.0.1:${port}/search?q=${encodeURIComponent('<script>alert(1)</script>')}`);
    assert.equal(res.status, 403);
  } finally { server.close(); }
  for (let i = 0; i < 20 && !fs.existsSync(eventsFile); i += 1) await new Promise((r) => setTimeout(r, 25));
  const month = new Date().toISOString().slice(0, 7);
  const output = path.join(dir, 'r.html');
  assert.equal(await main([eventsFile, '--month', month, '-o', output], { out: sink(), err: sink() }), 0);
  assert.match(fs.readFileSync(output, 'utf8'), /زرع كود في الصفحات \(XSS\)/);
});
