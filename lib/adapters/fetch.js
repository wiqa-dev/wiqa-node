'use strict';
// Adapters for Fetch-API frameworks: Hono, and any (Request) => Response handler (Next.js route
// handlers, Remix/React Router, SvelteKit, Bun.serve, Deno.serve).
const { Engine } = require('../core');
const { run } = require('../context');
const { fromFormData, DEFAULT_MAX_UPLOAD } = require('../upload');
const { MAX_INSPECTED_ERROR_BODY } = require('../response');
const redirect = require('../redirect');

const DEFAULT_MAX_BODY = 1_000_000;
const BINARY = /^(image|audio|video|font)\/|application\/(octet-stream|pdf|zip|gzip|x-tar|wasm|vnd\.)/i;
const engineOf = (options) => (options instanceof Engine ? options : new Engine(options));

async function factsOf(request, peer, maxBody, maxUpload) {
  const url = new URL(request.url);
  const headers = {};
  request.headers.forEach((value, name) => { headers[name] = value; });
  const facts = {
    path: url.pathname, queryPairs: [...url.searchParams], headers, peer, method: request.method,
    encrypted: url.protocol === 'https:',
  };
  const type = headers['content-type'] || '';
  const length = Number(headers['content-length'] || 0);
  if (!request.body) return facts;
  if (/multipart\/form-data/i.test(type)) {
    // a big upload is normal, so an over-limit form is logged, not blocked (raise maxUpload to inspect it)
    if (length > maxUpload) { facts.uninspected = 'form-over-maxUpload'; return facts; }
    try {
      [facts.formPairs, facts.uploads] = await fromFormData(await request.clone().formData());
    } catch { /* not parseable: the app will reject it */ }
    return facts;
  }
  if (BINARY.test(type)) return facts;
  // Any other body is read whatever its content-type: c.req.json() and JSON.parse(await req.text())
  // ignore the header, so a text/plain body is often JSON the app will use.
  if (length > maxBody) { facts.oversized = 'body-over-maxBody'; return facts; }
  const text = await request.clone().text();
  if (text.length > maxBody) { facts.oversized = 'body-over-maxBody'; return facts; }
  if (!text) return facts;
  try {
    facts.body = JSON.parse(text);
  } catch {
    if (/x-www-form-urlencoded/i.test(type) || (/^[^\s{[<]*=/.test(text) && !/\s/.test(text.slice(0, 200)))) {
      facts.formPairs = [...new URLSearchParams(text)];
    } else facts.body = text;
  }
  return facts;
}

const toResponse = (r) => new Response(r.body, { status: r.status, headers: r.headers });

/** The app's Response, checked: settings once per process, and a leaky 5xx replaced in block mode. */
async function inspect(engine, state, response) {
  if (!response || typeof response.status !== 'number') return response;
  if (state.inputs && redirect.inspect(redirect.locationIn(response.headers), state.inputs, engine.redirectHosts)) {
    return toResponse(engine.blockedResponse(state.inputs.blocked, state.ref));
  }
  engine.checkSettings(response.headers, state.https, state.path);
  if (response.status < 500 || !response.body) return response;
  const length = Number(response.headers.get('content-length') || 0);
  if (length > MAX_INSPECTED_ERROR_BODY) return response;
  const text = await response.clone().text();
  return engine.leakedError(text, state.path, state.ip, state.ref) ? toResponse(engine.errorResponse(state.ref)) : response;
}

const limits = (options) => [options.maxBody || DEFAULT_MAX_BODY, options.maxUpload || DEFAULT_MAX_UPLOAD];

/** export const GET = wiqa.fetch(handler, { mode: 'block' }) */
function fetchHandler(handler, options = {}) {
  const engine = engineOf(options);
  const [maxBody, maxUpload] = limits(options);
  const wrapped = async function wiqa(request, ...rest) {
    const peer = options.peer ? options.peer(request, ...rest) : null;
    const state = engine.begin(await factsOf(request, peer, maxBody, maxUpload));
    if (state.response) return toResponse(state.response);
    let status = 0;
    try {
      let response;
      try {
        response = await (state.inputs ? run(state.inputs, () => handler(request, ...rest)) : handler(request, ...rest));
      } catch (error) {
        if (!state.inputs?.blocked) { status = 500; throw error; }
      }
      response = state.inputs?.blocked ? toResponse(engine.blockedResponse(state.inputs.blocked, state.ref))
        : await inspect(engine, state, response);
      status = response?.status || 0;
      return response;
    } finally {
      state.finish(status);
    }
  };
  wrapped.engine = engine;
  return wrapped;
}

/** app.use(wiqa.hono({ mode: 'block' })) */
function hono(options = {}) {
  const engine = engineOf(options);
  const [maxBody, maxUpload] = limits(options);
  const middleware = async function wiqa(c, next) {
    const peer = c.env?.incoming?.socket?.remoteAddress || null; // @hono/node-server
    const state = engine.begin(await factsOf(c.req.raw, peer, maxBody, maxUpload));
    if (state.response) return toResponse(state.response);
    let status = 0;
    try {
      try {
        await (state.inputs ? run(state.inputs, next) : next());
      } catch (error) {
        if (!state.inputs?.blocked) { status = 500; throw error; }
      }
      const replaced = state.inputs?.blocked ? toResponse(engine.blockedResponse(state.inputs.blocked, state.ref))
        : await inspect(engine, state, c.res);
      if (replaced !== c.res) {
        c.res = undefined; // drop the app's response and its headers
        c.res = replaced;
      }
      status = c.res?.status || 0;
      return undefined;
    } finally {
      state.finish(status);
    }
  };
  middleware.engine = engine;
  return middleware;
}

module.exports = { fetch: fetchHandler, hono };
