'use strict';
// node bench/layers.js [folder]: server time per request over real sockets, one layer of wiqa at a time.
const path = require('node:path');
const { fork } = require('node:child_process');
const net = require('node:net');
const LAYERS = ['off', 'storage', 'begin', 'response', 'all'];

const text = (size) => JSON.stringify({ note: 'hello world '.repeat(Math.ceil(size / 12)).slice(0, size - 11) });
const CASES = { // CASE=name
  get: ['GET /?q=hello&page=2'],
  json200: ['POST /', 'application/json', text(200)],
  json10k: ['POST /', 'application/json', text(10240)],
  form: ['POST /', 'application/x-www-form-urlencoded', 'name=hello&email=a%40b.co&note=hello+world'],
  db5: ['GET /db?q=hello&page=2'],
};

function serve(folder, layer) {
  const http = require('node:http');
  const load = (name) => require(path.join(folder, name));
  const express = require('express');
  // all-x: everything but x, to see what x costs
  if (layer.startsWith('all-')) {
    const body = load('lib/adapters/body'); const shared = load('lib/adapters/shared'); const context = load('lib/context'); const { Engine } = load('lib/core');
    if (layer === 'all-keep') body.keepContext = () => {};
    if (layer === 'all-guard') shared.guardResponse = () => {};
    if (layer === 'all-run') context.run = (_, fn) => fn();
    if (layer === 'all-lazily') context.lazily = () => new context.RequestInputs('/');
    if (layer === 'all-begin') Engine.prototype.begin = () => ({ inputs: new context.RequestInputs('/'), finish() {}, path: '/' });
  }
  const app = express();
  if (layer !== 'bare') load('.').installGuards();
  const context = load('lib/context');
  const { Engine } = load('lib/core');
  const shared = load('lib/adapters/shared');
  const engine = new Engine({ mode: 'monitor', logger: { warn() {}, error() {} } });
  const facts = (req) => ({ path: req.path, ...shared.splitUrl(req.url), query: req.query, headers: req.headers, peer: '127.0.0.1', method: req.method });
  if (layer === 'storage') app.use((req, res, next) => context.run(context.collect({}), next));
  if (layer === 'begin') app.use((req, res, next) => { engine.begin(facts(req)); next(); });
  if (layer === 'response') app.use((req, res, next) => { shared.guardResponse(res, engine, { inputs: null, path: '/', ref: 'x' }); next(); });
  app.use(express.json(), express.urlencoded({ extended: true }));
  if (layer.startsWith('all')) app.use(load('.').express({ mode: 'monitor', logger: { warn() {}, error() {} } }));
  const { DatabaseSync } = require('node:sqlite');
  const db = new DatabaseSync(':memory:');
  app.use((req, res) => {
    if (req.path === '/db') for (let i = 0; i < 5; i++) db.prepare("SELECT 'hello' AS name").get();
    res.json({ ok: 1 });
  });
  const server = http.createServer(app).listen(0, '127.0.0.1', () => process.send({ port: server.address().port }));
  let before;
  process.on('message', (m) => {
    if (m === 'start') before = process.cpuUsage();
    if (m === 'stop') { const c = process.cpuUsage(before); process.send({ cpu: c.user + c.system }); }
    if (m === 'exit') process.exit(0);
  });
}

const once = (child, key) => new Promise((resolve) => child.on('message', function on(m) { if (key in m) { child.off('message', on); resolve(m[key]); } }));
/** n requests on one kept-alive socket, `depth` in flight at a time. */
function fire(port, n, depth = 32) {
  const [line, type, body] = CASES[process.env.CASE || 'get'];
  const request = `${line} HTTP/1.1\r\n${body ? `Content-Type: ${type}\r\nContent-Length: ${body.length}\r\n` : ''}Host: localhost\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\nCookie: sid=abcdef123456\r\nAccept: text/html\r\n\r\n${body || ''}`;
  return new Promise((resolve, reject) => {
    let sent = 0; let got = 0;
    const socket = net.connect(port, '127.0.0.1', () => { sent = depth; socket.write(request.repeat(depth)); });
    socket.on('error', reject);
    socket.on('data', (d) => {
      const answers = d.toString('latin1').split('HTTP/1.1 200').length - 1;
      got += answers;
      if (got >= n) { socket.destroy(); resolve(); return; }
      const more = Math.min(answers, n - sent);
      if (more > 0) { sent += more; socket.write(request.repeat(more)); }
    });
  });
}

async function main() {
  const folder = path.resolve(process.argv[2] || path.join(__dirname, '..'));
  const layers = process.argv[3] ? process.argv[3].split(',') : LAYERS;
  const best = {};
  for (let round = 0; round < 2; round++) {
    for (const layer of layers) {
      const child = fork(__filename, ['--serve', folder, layer]);
      const port = await once(child, 'port');
      await fire(port, 10000);
      for (let i = 0; i < 4; i++) {
        child.send('start');
        await fire(port, 6000);
        child.send('stop');
        const us = (await once(child, 'cpu')) / 6000;
        best[layer] = Math.min(best[layer] ?? Infinity, us);
      }
      child.send('exit');
    }
  }
  for (const layer of layers) console.log(layer.padEnd(10), best[layer].toFixed(1), 'us per request', (best[layer] - best[layers[0]]).toFixed(1), 'added');
}
if (process.argv[2] === '--serve') serve(process.argv[3], process.argv[4]);
else if (require.main === module) main();
module.exports = { fire, once };
