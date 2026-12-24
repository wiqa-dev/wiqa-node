'use strict';
// The real drivers and http stack, hooked: in block mode the dangerous call is refused before any
// connection is made, so no database server is needed.
const test = require('node:test');
const assert = require('node:assert/strict');
require('..');
const http = require('node:http');
const { RequestInputs, run, WiqaBlocked } = require('../lib/context');

function blockedInputs(strings) {
  const inputs = new RequestInputs();
  inputs.mode = 'block';
  inputs.strings = strings;
  return inputs;
}

test('pg: an injected query is refused before it is sent', async () => {
  const pg = require('pg');
  const client = new pg.Client({ host: '127.0.0.1', port: 1 });
  const user = "1 OR 1=1";
  await run(blockedInputs([user]), async () => {
    await assert.rejects(async () => client.query(`SELECT * FROM orders WHERE id = ${user}`), WiqaBlocked);
  });
  const pool = new pg.Pool({ host: '127.0.0.1', port: 1 });
  await run(blockedInputs([user]), async () => {
    await assert.rejects(async () => pool.query({ text: `DELETE FROM t WHERE id = ${user}` }), WiqaBlocked);
  });
  await pool.end();
});

test('mysql2: an injected query is refused before it is sent', async () => {
  const mysql = require('mysql2');
  const conn = mysql.createConnection({ host: '127.0.0.1', port: 1 });
  conn.on('error', () => {});
  const user = "x' OR '1'='1";
  run(blockedInputs([user]), () => {
    assert.throws(() => conn.query(`SELECT * FROM users WHERE name = '${user}'`), WiqaBlocked);
  });
  conn.destroy();
});

test('mysql2: ordinary queries work during a request, with a callback and as a stream', async () => {
  const connection = require('mysql2').createConnection({ host: '127.0.0.1', port: 1 });
  connection.on('error', () => {});
  const answers = await run(blockedInputs(['ali']), () => Promise.all(['query', 'execute'].map((method) => new Promise((resolve) => {
    connection[method]('SELECT 1 AS a', (error) => resolve(error.code));
  }))));
  assert.deepEqual(answers, ['ECONNREFUSED', 'ECONNREFUSED']);
  run(blockedInputs(['ali']), () => connection.query('SELECT 1 AS a').on('error', () => {}));
  connection.destroy();
});

test('mongodb driver: an operator object from the user is refused before it is sent', async () => {
  const { MongoClient } = require('mongodb');
  const client = new MongoClient('mongodb://127.0.0.1:1', { serverSelectionTimeoutMS: 100 });
  const users = client.db('app').collection('users');
  const sent = { $ne: '' };
  const inputs = blockedInputs([]);
  inputs.operatorValues = [sent];
  await run(inputs, async () => {
    await assert.rejects(async () => users.findOne({ username: 'admin', password: { $ne: '' } }), (e) => e instanceof WiqaBlocked && e.finding.location === 'mongo.users.findOne');
  });
  await client.close();
});

test('http.get to cloud metadata the user chose is refused before connecting', async () => {
  const url = 'http://169.254.169.254/latest/meta-data/';
  await run(blockedInputs([url]), async () => {
    const error = await new Promise((resolve) => {
      try {
        const req = http.get(url, () => resolve(null));
        req.on('error', resolve);
      } catch (e) { resolve(e); }
    });
    assert.ok(error instanceof WiqaBlocked, String(error));
  });
});

test('http.get to a user host that resolves inside is refused after the lookup', async () => {
  const lookup = (_host, _options, cb) => cb(null, [{ address: '10.0.0.5', family: 4 }]);
  await run(blockedInputs(['http://reports.internal.example/x']), async () => {
    const error = await new Promise((resolve) => {
      const req = http.get({ host: 'reports.internal.example', path: '/x', lookup }, () => resolve(null));
      req.on('error', resolve);
    });
    assert.ok(error instanceof WiqaBlocked, String(error));
    assert.equal(error.finding.detail, 'private-network');
  });
});
