'use strict';
// A secret in a link is not written to the log. The same cases as in the Python and PHP packages.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { hider } = require('../lib/logged-path');
const { Engine } = require('..');

const CASES = [
  ['/reset-password/aB3xY9kLm2', '/reset-password/***'],
  ['/password/reset/MQ/c5-abcdef/', '/password/reset/***/***/'],
  ['/email/verify/5/0a1b2c', '/email/verify/***/***'],
  ['/verifyEmail/xyz', '/verifyEmail/***'],
  ['/invite/accept', '/invite/***'],
  ['/api/v1/tokens/77', '/api/v1/tokens/***'],
  ['/magic-link/abc', '/magic-link/***'],
  ['/d/5f3a9c2e7b1d4f6a8c0e', '/d/***'],
  ['/d/7c9e6679-7425-40de-944b-e07fc1f90ae7', '/d/***'],
  ['/d/aB3-xY9k2Lm_q7Rs-1', '/d/***'],
  ['/d/aB3k9xYz-aB3k9xYz-1.pdf', '/d/***'],
  ['/s/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOjEyfQ.x', '/s/***'],
  ['/', '/'],
  ['/orders/1234567890', '/orders/1234567890'],
  ['/users/42/edit', '/users/42/edit'],
  ['/products/iphone-15-pro-max-256gb', '/products/iphone-15-pro-max-256gb'],
  ['/blog/2026/12/29/best-coffee-machines-of-2026', '/blog/2026/12/29/best-coffee-machines-of-2026'],
  ['/posts/%D9%82%D9%87%D9%88%D8%A9-%D8%B9%D8%B1%D8%A8%D9%8A%D8%A9', '/posts/%D9%82%D9%87%D9%88%D8%A9-%D8%B9%D8%B1%D8%A8%D9%8A%D8%A9'],
  ['/منتجات/قهوة-عربية-محمصة-250', '/منتجات/قهوة-عربية-محمصة-250'],
  ['/preset/list', '/preset/list'],
  ['/tokenizer/docs', '/tokenizer/docs'],
  ['/d/a1b2c3d4xxxxxx😀', '/d/a1b2c3d4xxxxxx😀'],
  ['/files/../../etc/passwd', '/files/../../etc/passwd'],
];
const SECRET = 'aB3xY9kLm2';

test('secrets in a path are hidden, and ordinary parts stay', () => {
  for (const [sent, logged] of CASES) assert.strictEqual(hider()(sent), logged, sent);
  assert.strictEqual(hider(['/share/*'])('/share/summer'), '/share/***');
  assert.strictEqual(hider(['/share/*'])('/share/summer/photos'), '/share/summer/photos');
  assert.strictEqual(hider()(`/${'x'.repeat(2000)}`).length, 300);
  for (const wrong of ['/share/*', ['share'], [1]]) assert.throws(() => hider(wrong), /hidePaths looks like/);
});

test('neither the log nor the events file holds the secret, and onFinding gets the real path', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wiqa-path-'));
  const eventsFile = path.join(dir, 'events.jsonl');
  const lines = [], told = [];
  const log = (line) => lines.push(line);
  const engine = new Engine({ mode: 'block', eventsFile, guardQueries: false, logger: { warn: log, error: log }, onFinding: (_, at) => told.push(at) });
  const at = `/reset/${SECRET}`;
  engine.report({ kind: 'sql-injection', location: 'body.q', detail: 'union' }, at, '203.0.113.5', 'r');
  engine.report({ kind: 'error-leak', location: at, detail: 'stack-trace' }, at, '203.0.113.5', 'r');
  engine.logEvent({ kind: 'misconfig', location: at, detail: 'debug' }, at, '203.0.113.5', 'r');
  const events = fs.readFileSync(eventsFile, 'utf8');
  fs.rmSync(dir, { recursive: true });
  assert.strictEqual(lines.length, 3);
  assert.ok(!lines.join().includes(SECRET) && !events.includes(SECRET), lines.join());
  assert.ok(lines[0].includes('/reset/*** ') && events.includes('/reset/***'));
  assert.deepStrictEqual(told, [at, at, at]);
});
