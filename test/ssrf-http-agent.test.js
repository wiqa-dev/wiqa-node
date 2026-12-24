'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const wiqa = require('..');
const { collect, run } = require('../lib/context');

wiqa.installGuards();

const listen = async (use) => {
  const server = http.createServer((_req, res) => res.end('ok'));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try { await use(server.address().port); } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
};
const during = (text, work, setup = () => {}) => {
  const inputs = collect({ queryPairs: [['h', text]] }); inputs.mode = 'block'; setup(inputs);
  return run(inputs, work);
};
const finished = (request) => new Promise((resolve, reject) => {
  request.on('response', (res) => { res.resume(); res.on('end', () => setImmediate(resolve, res.statusCode)); }).on('error', reject);
});

for (const host of ['127.0.0.1', 'localhost']) {
  test(`a connection an http agent kept open to ${host} is judged when a request takes it`, () => listen(async (port) => {
    const agent = new http.Agent({ keepAlive: true });
    const ways = {
      options: () => finished(http.get({ host, port, agent, family: 4 })),
      address: () => finished(http.get(`http://${host}:${port}/`, { agent, family: 4 })),
      url: () => finished(http.get(new URL(`http://${host}:${port}/`), { agent, family: 4 })),
    };
    try {
      for (const [name, get] of Object.entries(ways)) {
        assert.equal(await get(), 200);
        await during(host, async () => assert.rejects(async () => get(), /ssrf/, name));
        assert.equal(await get(), 200, 'the app goes on');
        assert.equal(await during('shop.example', get), 200, 'a host the user did not name');
        assert.equal(await during(`${host}:${port}`, get, (inputs) => inputs.internalHosts.add(`${host}:${port}`)), 200, 'declared');
      }
    } finally { agent.destroy(); }
  }));

  test(`a connection undici kept open to ${host} is judged when a request takes it`, () => listen(async (port) => {
    const undici = require('undici');
    const agent = new undici.Agent({ connect: { family: 4 } });
    const pool = new undici.Pool(`http://${host}:${port}`, { connect: { family: 4 } });
    const ways = {
      agent: async () => { const r = await undici.request(`http://${host}:${port}/`, { dispatcher: agent }); await r.body.dump(); return r.statusCode; },
      pool: async () => { const r = await pool.request({ path: '/', method: 'GET' }); await r.body.dump(); return r.statusCode; },
    };
    try {
      for (const [name, get] of Object.entries(ways)) {
        assert.equal(await get(), 200);
        await during(host, async () => assert.rejects(get(), /ssrf/, name));
        assert.equal(await get(), 200, 'the app goes on');
        assert.equal(await during('shop.example', get), 200, 'a host the user did not name');
      }
    } finally { await agent.destroy(); await pool.destroy(); }
  }));
}
