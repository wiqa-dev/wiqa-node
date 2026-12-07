'use strict';
// Adapters for frameworks on Node's http server: Express (and NestJS on Express), Fastify (and NestJS
// on Fastify), Koa, and a plain http handler.
const { Engine } = require('../core');
const { run } = require('../context');
const { splitUrl, sendNode, guardResponse } = require('./shared');

const engineOf = (options) => (options instanceof Engine ? options : new Engine(options));

function start(engine, res, facts, next) {
  const state = engine.begin(facts);
  if (state.response) { sendNode(res, state.response); return; }
  res.once('finish', state.finish);
  res.once('close', state.finish);
  if (!state.inputs) { next(); return; }
  guardResponse(res, engine, state);
  run(state.inputs, next);
}

/** app.use(wiqa.express({ mode: 'block' })) after express.json() / express.urlencoded(). */
function express(options = {}) {
  const engine = engineOf(options);
  const middleware = function wiqa(req, res, next) {
    const { path, queryPairs } = splitUrl(req.originalUrl || req.url);
    start(engine, res, {
      path, queryPairs, query: req.query, body: req.body, headers: req.headers, peer: req.socket?.remoteAddress,
    }, next);
  };
  middleware.engine = engine;
  return middleware;
}

/** fastify.register(wiqa.fastify({ mode: 'block' })). Runs after Fastify parsed the body. */
function fastify(options = {}) {
  const engine = engineOf(options);
  function plugin(instance, _opts, done) {
    instance.addHook('preHandler', (request, reply, next) => {
      const { path, queryPairs } = splitUrl(request.raw.url);
      const facts = {
        path, queryPairs, query: request.query, body: request.body, headers: request.headers,
        peer: request.raw.socket?.remoteAddress,
      };
      const state = engine.begin(facts);
      if (state.response) {
        reply.code(state.response.status).headers(state.response.headers).send(state.response.body);
        return;
      }
      reply.raw.once('finish', state.finish);
      reply.raw.once('close', state.finish);
      if (!state.inputs) { next(); return; }
      guardResponse(reply.raw, engine, state);
      run(state.inputs, next);
    });
    done();
  }
  plugin[Symbol.for('skip-override')] = true; // apply to the whole app, like fastify-plugin does
  plugin[Symbol.for('fastify.display-name')] = 'wiqa';
  plugin.engine = engine;
  return plugin;
}

function koaRespond(ctx, response) {
  ctx.status = response.status;
  for (const name of Object.keys(ctx.response.headers)) ctx.remove(name);
  ctx.body = response.body;
  ctx.set(response.headers);
}

/** app.use(wiqa.koa({ mode: 'block' })) after a body parser. */
function koa(options = {}) {
  const engine = engineOf(options);
  const middleware = async function wiqa(ctx, next) {
    const { path, queryPairs } = splitUrl(ctx.originalUrl);
    const state = engine.begin({
      path, queryPairs, query: ctx.query, body: ctx.request.body, headers: ctx.headers, peer: ctx.req.socket?.remoteAddress,
    });
    if (state.response) { koaRespond(ctx, state.response); return; }
    try {
      if (!state.inputs) { await next(); return; }
      try {
        await run(state.inputs, next);
      } catch (error) {
        if (!state.inputs.blocked) throw error;
      }
      if (state.inputs.blocked) koaRespond(ctx, engine.blockedResponse(state.inputs.blocked, state.ref));
    } finally {
      state.finish();
    }
  };
  middleware.engine = engine;
  return middleware;
}

/** http.createServer(wiqa.http(handler, { mode: 'block' })). Body is checked if req.body is already set. */
function http(handler, options = {}) {
  const engine = engineOf(options);
  const wrapped = function wiqa(req, res) {
    const { path, queryPairs } = splitUrl(req.url);
    start(engine, res, { path, queryPairs, body: req.body, headers: req.headers, peer: req.socket?.remoteAddress },
      () => handler(req, res));
  };
  wrapped.engine = engine;
  return wrapped;
}

module.exports = { express, fastify, koa, http, engineOf };
