'use strict';
// Adapters for frameworks on Node's http server: Express (and NestJS on Express), Fastify (and NestJS
// on Fastify), Koa, and a plain http handler.
const { Engine } = require('../core');
const { run } = require('../context');
const { splitUrl, sendNode, guardResponse } = require('./shared');
const { fromObjects } = require('../upload');
const redirect = require('../redirect');

const engineOf = (options) => (options instanceof Engine ? options : new Engine(options));

const watchEnd = (res, state) => {
  res.once('finish', () => state.finish(res.statusCode));
  res.once('close', () => state.finish(res.headersSent ? res.statusCode : 0));
};

/** Lets the hooks read a body the framework sets after wiqa ran (see RequestInputs.refresh). */
function followBody(inputs, readBody, engine, multipart = false) {
  if (!inputs) return;
  const atDoor = readBody();
  inputs.seenBody(atDoor);
  inputs.lateBody = readBody;
  // multer runs per route, after wiqa, by design: its fields are read at the call, no warning needed
  if (engine && !multipart && atDoor === undefined && !engine.lateBodyWarned) {
    inputs.onLateBody = () => {
      if (engine.lateBodyWarned) return;
      engine.lateBodyWarned = true;
      engine.logger.warn('wiqa: the request body was parsed after wiqa ran. Mount wiqa after express.json() / '
        + 'express.urlencoded() so it can also check the body before your code runs (queries, commands '
        + 'and files are still checked).');
    };
  }
}

function start(engine, res, facts, next, readBody) {
  const state = engine.begin(facts);
  if (state.response) { sendNode(res, state.response); return; }
  watchEnd(res, state);
  guardResponse(res, engine, state);
  if (!state.inputs) { next(); return; }
  if (readBody) followBody(state.inputs, readBody, engine, /multipart\//i.test(facts.headers?.['content-type'] || ''));
  run(state.inputs, next);
}

const socketFacts = (req) => ({ method: req.method, peer: req.socket?.remoteAddress, encrypted: req.socket?.encrypted });

/** app.use(wiqa.express({ mode: 'block' })) after express.json() / express.urlencoded(). */
function express(options = {}) {
  const engine = engineOf(options);
  const middleware = function wiqa(req, res, next) {
    const { path, queryPairs } = splitUrl(req.originalUrl || req.url);
    start(engine, res, {
      path, queryPairs, query: req.query, body: req.body, headers: req.headers, ...socketFacts(req),
      uploads: fromObjects(req.file, req.files),
    }, next, () => req.body);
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
        path, queryPairs, query: request.query, body: request.body, headers: request.headers, ...socketFacts(request.raw),
        uploads: fromObjects(request.body), // @fastify/multipart with attachFieldsToBody
      };
      const state = engine.begin(facts);
      if (state.response) {
        reply.code(state.response.status).headers(state.response.headers).send(state.response.body);
        return;
      }
      watchEnd(reply.raw, state);
      guardResponse(reply.raw, engine, state);
      if (!state.inputs) { next(); return; }
      followBody(state.inputs, () => request.body);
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
      path, queryPairs, query: ctx.query, body: ctx.request.body, headers: ctx.headers, ...socketFacts(ctx.req),
      uploads: fromObjects(ctx.request.files, ctx.file, ctx.files),
    });
    if (state.response) { koaRespond(ctx, state.response); return; }
    followBody(state.inputs, () => ctx.request.body);
    let status = 0;
    try {
      try {
        await (state.inputs ? run(state.inputs, next) : next());
      } catch (error) {
        if (!state.inputs?.blocked) {
          status = Number(error?.status || error?.statusCode) || 500; // ctx.throw(401) on a failed login
          throw error;
        }
      }
      if (state.inputs) redirect.inspect(ctx.response.get('Location') || undefined, state.inputs, engine.redirectHosts);
      if (state.inputs?.blocked) {
        koaRespond(ctx, engine.blockedResponse(state.inputs.blocked, state.ref));
      } else {
        engine.checkSettings(ctx.response.headers, state.https, path);
        if (ctx.status >= 500 && ctx.body !== undefined && ctx.body !== null && typeof ctx.body.pipe !== 'function') {
          const body = Buffer.isBuffer(ctx.body) || typeof ctx.body === 'string' ? ctx.body : JSON.stringify(ctx.body);
          if (engine.leakedError(body, path, state.ip, state.ref)) koaRespond(ctx, engine.errorResponse(state.ref));
        }
      }
      status = ctx.status;
    } finally {
      state.finish(status);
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
    start(engine, res, { path, queryPairs, body: req.body, headers: req.headers, ...socketFacts(req) },
      () => handler(req, res), () => req.body);
  };
  wrapped.engine = engine;
  return wrapped;
}

module.exports = { express, fastify, koa, http, engineOf };
