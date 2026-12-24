'use strict';
// A misspelled option leaves its protection off, so the log has to say it.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const wiqa = require('..');

function said(make, options) {
  const lines = [];
  make({ ...options, logger: { warn: (line) => lines.push(line), error: (line) => lines.push(line) } });
  return lines;
}

test('an option that does not exist is named in the log, with the one that was meant', () => {
  assert.match(said(wiqa.express, { mode: 'block', banafter: 5 })[0], /'banafter'.*'banAfter'/);
  assert.match(said(wiqa.fastify, { ban_after: 5 })[0], /'ban_after'.*'banAfter'/);
  assert.match(said(wiqa.koa, { user: () => 1 })[0], /'user'.*setUser/);
  assert.equal(said(wiqa.express, { nothing: 1 }).length, 1);
});

test('every option in the types is known and in the README', () => {
  const types = fs.readFileSync(path.join(__dirname, '..', 'index.d.ts'), 'utf8');
  const readme = fs.readFileSync(path.join(__dirname, '..', 'README.md'), 'utf8');
  const names = [...types.match(/interface Options \{([\s\S]*?)\n\}/)[1].matchAll(/^ {2}(\w+)\?:/gm)].map((m) => m[1]).concat('peer');
  assert.ok(names.length > 20);
  const known = Object.fromEntries(names.filter((n) => !['mode', 'logger', 'crossSite', 'massAssignment'].includes(n)).map((n) => [n, undefined]));
  assert.deepEqual(said(wiqa.express, known), []);
  for (const name of names) assert.ok(readme.includes(`| \`${name}\` |`), name);
});
