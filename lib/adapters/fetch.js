'use strict';
// Adapters for Fetch-API frameworks: Hono, and any (Request) => Response handler (Next.js route
// handlers, Remix/React Router, SvelteKit, Bun.serve, Deno.serve).
const { Engine } = require('../core');
const { run } = require('../context');

const DEFAULT_MAX_BODY = 1_000_000;
const engineOf = (options) => (options instanceof Engine ? options : new Engine(options));

async function factsOf(request, peer, maxBody) {
  const url = new URL(request.url);
  const headers = {};
  request.headers.forEach((value, name) => { headers[name] = value; });
  const facts = { path: url.pathname, queryPairs: [...url.searchParams], headers, peer };
  const type = headers['content-type'] || '';
  const length = Number(headers['content-length'] || 0);
  if (request.body && length <= maxBody && /json|x-www-form-urlencoded/.test(type)) {
    const text = await request.clone().text();
    if (text.length <= maxBody) {
      if (type.includes('json')) {
        try { facts.body = JSON.parse(text); } catch { /* the app will reject it */ }
      } else facts.formPairs = [...new URLSearchParams(text)];
    }
  }
  return facts;
}

const toResponse = (r) => new Response(r.body, { status: r.status, headers: r.headers });

/** export const GET = wiqa.fetch(handler, { mode: 'block' }) */
function fetchHandler(handler, options = {}) {
  const engine = engineOf(options);
  const maxBody = options.maxBody || DEFAULT_MAX_BODY;
  const wrapped = async function wiqa(request, ...rest) {
    const state = engine.begin(await factsOf(request, options.peer ? options.peer(request, ...rest) : null, maxBody));
    if (state.response) return toResponse(state.response);
    try {
      if (!state.inputs) return await handler(request, ...rest);
      let response;
      try {
        response = await run(state.inputs, () => handler(request, ...rest));
      } catch (error) {
        if (!state.inputs.blocked) throw error;
      }
      return state.inputs.blocked ? toResponse(engine.blockedResponse(state.inputs.blocked, state.ref)) : response;
    } finally {
      state.finish();
    }
  };
  wrapped.engine = engine;
  return wrapped;
}

/** app.use(wiqa.hono({ mode: 'block' })) */
function hono(options = {}) {
  const engine = engineOf(options);
  const maxBody = options.maxBody || DEFAULT_MAX_BODY;
  const middleware = async function wiqa(c, next) {
    const peer = c.env?.incoming?.socket?.remoteAddress || null; // @hono/node-server
    const state = engine.begin(await factsOf(c.req.raw, peer, maxBody));
    if (state.response) return toResponse(state.response);
    try {
      if (!state.inputs) { await next(); return undefined; }
      try {
        await run(state.inputs, next);
      } catch (error) {
        if (!state.inputs.blocked) throw error;
      }
      if (state.inputs.blocked) {
        c.res = undefined; // drop the app's response and its headers
        c.res = toResponse(engine.blockedResponse(state.inputs.blocked, state.ref));
      }
      return undefined;
    } finally {
      state.finish();
    }
  };
  middleware.engine = engine;
  return middleware;
}

module.exports = { fetch: fetchHandler, hono };
