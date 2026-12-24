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

test('a request that waited in line for a new connection opens it as its own', () => listen(async (port) => {
  const agent = new http.Agent({ keepAlive: false, maxSockets: 1 });
  const get = () => finished(http.get({ host: '127.0.0.1', port, agent }));
  try {
    const first = during('shop.example', get);
    const refused = during('127.0.0.1', async () => assert.rejects(get(), /ssrf/));
    const last = during('shop.example', get);
    assert.deepEqual([await first, await last], [200, 200]);
    await refused;
  } finally { agent.destroy(); }
}));

test('a request that waited in line for the connection of another is judged as its own', () => listen(async (port) => {
  const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  const get = () => finished(http.get({ host: '127.0.0.1', port, agent }));
  try {
    const first = get();
    const refused = during('127.0.0.1', async () => assert.rejects(get(), /ssrf/));
    const other = during('shop.example', get); // gets a new connection when the refused one is closed
    const refusedToo = during('127.0.0.1', async () => assert.rejects(get(), /ssrf/));
    const last = get();
    assert.deepEqual([await first, await other, await last], [200, 200, 200]);
    await refused; await refusedToo;
    assert.equal(await get(), 200);
  } finally { agent.destroy(); }
}));

test('an open HTTP/2 session is judged at each request', async () => {
  const http2 = require('node:http2');
  const server = http2.createServer((_req, res) => res.end('ok'));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const session = http2.connect(`http://127.0.0.1:${server.address().port}`);
  const get = () => new Promise((resolve, reject) => {
    const stream = session.request({ ':path': '/' });
    stream.resume().on('end', () => resolve('done')).on('error', reject);
    stream.end();
  });
  try {
    assert.equal(await get(), 'done');
    await during('127.0.0.1', async () => assert.rejects(async () => get(), /ssrf/));
    assert.equal(await during('shop.example', get), 'done');
  } finally { session.destroy(); await new Promise((resolve) => server.close(resolve)); }
});

test('undici through a proxy of the app: the address the user gave is the proxy\'s business', async () => {
  const undici = require('undici');
  const net = require('node:net');
  await listen(async (port) => {
    const proxy = http.createServer().on('connect', (_req, socket) => {
      const out = net.connect(port, '127.0.0.1', () => { socket.write('HTTP/1.1 200 ok\r\n\r\n'); out.pipe(socket).pipe(out); });
      out.on('error', () => socket.destroy()); socket.on('error', () => out.destroy());
    });
    await new Promise((resolve) => proxy.listen(0, '127.0.0.1', resolve));
    const dispatcher = new undici.ProxyAgent(`http://127.0.0.1:${proxy.address().port}`);
    const get = async () => { const r = await undici.request(`http://shop.example:${port}/`, { dispatcher }); await r.body.dump(); return r.statusCode; };
    try {
      assert.equal(await get(), 200);
      assert.equal(await during('shop.example', get), 200);
    } finally { await dispatcher.destroy(); proxy.closeAllConnections(); proxy.close(); }
  });
});

test('no listener stays on the sockets of the app', () => {
  const socket = new (require('node:net').Socket)();
  socket.on('error', () => {});
  for (let i = 0; i < 5; i += 1) socket.connect(1, '127.0.0.1');
  assert.equal(socket.listenerCount('connect'), 0);
  socket.destroy();
});
