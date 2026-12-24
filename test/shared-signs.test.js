'use strict';
// A user who types a sign or a word that the app's own statement holds too is not an attacker.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const { DatabaseSync } = require('node:sqlite');
const wiqa = require('..');

test('text the app\'s own statement holds too is refused neither with bound values nor after the statement is known', async (t) => {
  const db = new DatabaseSync(':memory:');
  db.exec('CREATE TABLE notes (title, state)');
  const app = express();
  app.use(wiqa.express({ mode: 'block' }));
  app.get('/bound', (req, res) => res.json(db.prepare("SELECT * FROM notes WHERE title = ? AND state = 'open'").all(req.query.q)));
  app.get('/built', (req, res) => res.json(db.prepare(`SELECT * FROM notes WHERE state = 'open' AND title = '${req.query.q}'`).all()));
  const server = await new Promise((resolve) => { const s = app.listen(0, () => resolve(s)); });
  t.after(() => server.close());
  const status = async (path, q) => (await fetch(`http://127.0.0.1:${server.address().port}${path}?q=${encodeURIComponent(q)}`)).status;

  for (const sign of ['*', '=', ',']) assert.equal(await status('/bound', sign), 200, sign);
  assert.equal(await status('/bound', 'hello'), 200);
  for (const q of ["'", "' ", "n'", 'select * from', "= 'open'"]) assert.equal(await status('/bound', q), 200, q);
  assert.equal(await status('/built', 'hello'), 200);
  for (const q of ["'", "x' OR '1'='1", "' OR 1=1 --"]) assert.equal(await status('/built', q), 403, q);
  assert.equal(await status('/built', "x' OR '1'='1"), 403); // a refused statement is never taken as known
});
