'use strict';
// Adapters for Fetch-API frameworks: Hono, and any (Request) => Response handler (Next.js route
// handlers, Remix/React Router, SvelteKit, Bun.serve, Deno.serve).
const { Engine } = require('../core');
const { run } = require('../context');
const { fromFormData, DEFAULT_MAX_UPLOAD } = require('../upload');
const { MAX_INSPECTED_ERROR_BODY } = require('../response');
const { DEFAULT_MAX_BODY, BINARY, MULTIPART, textFacts, watchedStream, hasBoundary, tooLarge, HEAD } = require('./body');
const redirect = require('../redirect');

const engineOf = (options) => (options instanceof Engine ? options : new Engine(options));

/** The beginning of a body, read from a copy of it. */
async function headOf(request) {
  const reader = request.clone().body.getReader();
  const pieces = [];
  for (let size = 0; size < HEAD;) {
    const { done, value } = await reader.read();
    if (done) break;
    pieces.push(value);
    size += value.length;
  }
  reader.cancel().catch(() => {});
  return Buffer.concat(pieces).toString('utf8', 0, HEAD);
}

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
  if (MULTIPART.test(type)) {
    // up to maxUpload it is read before the handler runs; bigger, or of unknown size, while the handler reads it
    if (!length || length > maxUpload) { facts.streamed = hasBoundary(type); return facts; }
    try {
      [facts.formPairs, facts.uploads] = await fromFormData(await request.clone().formData());
    } catch { /* not parseable: the app will reject it */ }
    return facts;
  }
  if (BINARY.test(type)) return facts;
  // Any other body is read whatever its content-type: c.req.json() and JSON.parse(await req.text())
  // ignore the header, so a text/plain body is often JSON the app will use.
  if (length > maxBody) return { ...facts, ...tooLarge(type, await headOf(request)) };
  const text = await request.clone().text();
  if (text.length > maxBody) return { ...facts, ...tooLarge(type, text.slice(0, HEAD)) };
  return { ...facts, ...textFacts(text, type) };
}

/** The same request, with a body that is judged on its way to the handler. */
function streamed(request, inputs) {
  const body = watchedStream(request.body, request.headers.get('content-type'), inputs);
  return new request.constructor(request, { body, duplex: 'half' }); // NextRequest stays one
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
    const facts = await factsOf(request, peer, maxBody, maxUpload);
    const state = engine.begin(facts);
    if (state.response) return toResponse(state.response);
    const seen = facts.streamed && state.inputs ? streamed(request, state.inputs) : request;
    let status = 0;
    try {
      let response;
      try {
        response = await (state.inputs ? run(state.inputs, () => handler(seen, ...rest)) : handler(request, ...rest));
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
    const facts = await factsOf(c.req.raw, peer, maxBody, maxUpload);
    const state = engine.begin(facts);
    if (state.response) return toResponse(state.response);
    if (facts.streamed && state.inputs) c.req.raw = streamed(c.req.raw, state.inputs);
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
