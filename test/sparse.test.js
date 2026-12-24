'use strict';
// A form field named a[4294967294] is a few bytes, and makes an array of 4 billion empty places in some body parsers
// (multer's). Visiting every place would stop the whole server for minutes.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const multer = require('multer');
const wiqa = require('..');

const FAR = 4294967294;

for (const mode of ['monitor', 'block']) {
  test(`${mode}: a field with a huge index does not stop the server, and its value is still judged`, { timeout: 20_000 }, async (t) => {
    const app = express();
    app.use(wiqa.express({ mode }));
    app.post('/', multer({ limits: {} }).any(), (req, res) => res.json({ length: req.body.a.length }));
    const server = await new Promise((resolve) => { const s = app.listen(0, () => resolve(s)); });
    t.after(() => server.close());
    const send = (value) => {
      const form = new FormData();
      form.append(`a[${FAR}]`, value);
      return fetch(`http://127.0.0.1:${server.address().port}/`, { method: 'POST', body: form });
    };
    const started = Date.now();
    const response = await send('hello');
    assert.deepEqual(await response.json(), { length: FAR + 1 });
    assert.equal((await send('<script>alert(1)</script>')).status, mode === 'block' ? 403 : 200);
    assert.ok(Date.now() - started < 5000);
  });
}
