'use strict';
// Serves every probe over HTTP, sends it a harmless and an attacking input, and prints what came back:
// RESULT {probe: {safe, attack, warned}, depths, warnings}. wrap(handler) puts wiqa in front, or not (off).
const http = require('node:http');
const { PROBES, SAFE, connections, send, chains } = require('./probes.cjs');

async function drive({ wrap, h, mods, onlyServers, only }) {
  const lines = [];
  const warnings = [];
  process.on('warning', (w) => warnings.push(w.code || w.name));
  const ctx = { ...connections(), dir: process.env.WIQA_DIR, port: 0 };
  const names = Object.keys(PROBES).filter((name) => (!PROBES[name].servers || onlyServers) && (!PROBES[name].needs || mods[PROBES[name].needs])
    && (!only || only.includes(name)));
  const handler = async (req, res) => {
    const url = new URL(req.url, 'http://x');
    if (url.pathname === '/ok') { res.end('ok'); return; }
    const name = decodeURIComponent(url.pathname.slice(1));
    let status = 200;
    let answer;
    try { answer = { ok: await PROBES[name].act(h, url.searchParams.get('v'), ctx, req, res) }; } catch (error) {
      status = 500;
      answer = { error: error.code || error.name };
    }
    if (!res.writableEnded) { res.statusCode = status; res.end(JSON.stringify(answer)); }
  };
  const server = http.createServer(wrap(handler, { warn: (line) => lines.push(String(line)), error: (line) => lines.push(String(line)) }));
  await new Promise((resolve) => { server.listen(0, '127.0.0.1', resolve); });
  ctx.port = server.address().port;
  const results = {};
  for (const name of names) {
    results[name] = {};
    for (const [kind, value] of [['safe', SAFE], ['attack', PROBES[name].attack]]) {
      if (value === undefined) continue;
      const before = lines.length;
      results[name][kind] = await send(ctx.port, name, value);
      results[name][`${kind}Warned`] = lines.length - before;
    }
  }
  const depths = chains(mods);
  await ctx.close();
  server.closeAllConnections();
  console.log(`RESULT ${JSON.stringify({ results, depths, warnings: warnings.filter((w) => w !== 'ExperimentalWarning') })}`);
  process.exit(0);
}

module.exports = { drive };
