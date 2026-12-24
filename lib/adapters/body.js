'use strict';
// Reading a request body the app has not read yet: whole, before the handler, for a plain http server; and
// part by part for @fastify/multipart when the app streams its uploads.
const http = require('node:http');
const { current } = require('../context');
const detect = require('../detect');
const { SNIFF_BYTES, fromFormData } = require('../upload');
const { judge } = require('../guards/upload');

const DEFAULT_MAX_BODY = 1_000_000;
const BINARY = /^(image|audio|video|font)\/|application\/(octet-stream|pdf|zip|gzip|x-tar|wasm|vnd\.)/i;
const MULTIPART = /multipart\/form-data/i;

/** Facts from a text body, whatever its content-type says: apps JSON.parse text/plain bodies too. */
function textFacts(text, type) {
  if (!text) return {};
  try { return { body: JSON.parse(text) }; } catch { /* not JSON */ }
  if (/x-www-form-urlencoded/i.test(type) || (/^[^\s{[<]*=/.test(text) && !/\s/.test(text.slice(0, 200)))) {
    return { formPairs: [...new URLSearchParams(text)] };
  }
  return { body: text };
}

/** The body as the app will see it, so the hooks and the mass assignment check know what was sent. */
async function bufferFacts(buffer, type) {
  if (!MULTIPART.test(type)) return textFacts(buffer.toString('utf8'), type);
  try {
    const form = await new Response(buffer, { headers: { 'content-type': type } }).formData();
    const [formPairs, uploads] = await fromFormData(form);
    return { formPairs, uploads };
  } catch { return {}; } // not parseable: the app will reject it
}

/** True when a body is on its way and nobody has started reading it. */
function bodyAhead(req) {
  const { 'transfer-encoding': chunked, 'content-length': length } = req.headers;
  return req instanceof http.IncomingMessage && req.body === undefined && !req.complete && !req.readableDidRead
    && req.readableLength === 0 && Boolean(chunked || Number(length) > 0);
}

/**
 * Keeps the body aside until it is complete or over the limit. The stream is not consumed: what the parser
 * pushes is held, and release() hands it over, so the app reads its body as if nothing had happened.
 */
function holdBody(req, limit) {
  const { push } = req;
  const held = [];
  let size = 0;
  return new Promise((resolve) => {
    const finish = (over) => resolve({
      over,
      buffer: over ? null : Buffer.concat(held.filter(Boolean)),
      release() {
        delete req.push;
        for (const chunk of held) push.call(req, chunk);
      },
    });
    req.push = (chunk) => {
      held.push(chunk);
      if (chunk === null) finish(false);
      else if ((size += chunk.length) > limit) finish(true);
      return true;
    };
  });
}

/** What the engine should know about the body: {facts, release}. */
async function readBody(req, { maxBody, maxUpload }) {
  const type = String(req.headers['content-type'] || '');
  const nothing = { facts: {}, release() {} };
  if (!bodyAhead(req) || (BINARY.test(type) && !MULTIPART.test(type))) return nothing;
  const multipart = MULTIPART.test(type);
  const limit = multipart ? maxUpload : maxBody;
  const tooBig = multipart ? { uninspected: 'form-over-maxUpload' } : { oversized: 'body-over-maxBody' };
  if (Number(req.headers['content-length']) > limit) return { ...nothing, facts: tooBig };
  const { over, buffer, release } = await holdBody(req, limit);
  return { facts: over ? tooBig : await bufferFacts(buffer, type), release };
}

// ---------- @fastify/multipart ----------

/** The first bytes of a stream, put back so the reader after us still gets the whole file. */
async function peek(stream) {
  const chunks = [];
  let size = 0;
  const ended = () => stream.destroyed || stream.readableEnded || stream._readableState?.ended;
  while (size < SNIFF_BYTES) {
    // reading an empty stream that has ended would emit "end" before the app listens for it
    const chunk = stream.readableLength || !ended() ? stream.read() : null;
    if (chunk !== null) { chunks.push(chunk); size += chunk.length; continue; }
    if (ended()) break;
    await new Promise((resolve) => {
      const events = ['readable', 'end', 'error', 'close'];
      const done = () => { for (const name of events) stream.off(name, done); resolve(); };
      for (const name of events) stream.on(name, done);
    });
  }
  const head = Buffer.concat(chunks);
  if (head.length && !stream.destroyed) stream.unshift(head);
  await new Promise((resolve) => { setImmediate(resolve); }); // lets the stream forget our listener
  return head.subarray(0, SNIFF_BYTES);
}

const fieldsOf = (fields) => Object.fromEntries(Object.entries(fields || {}).map(([name, field]) => {
  const values = [field].flat().filter((f) => f && f.type === 'field').map((f) => f.value);
  return [name, values.length > 1 ? values : values[0]];
}).filter(([, value]) => value !== undefined));

/** Watches request.file(), files() and parts(); saveRequestFiles() reads through parts(). */
function watchParts(request, inputs) {
  if (typeof request.isMultipart !== 'function' || !request.isMultipart() || request.body) return;
  const seen = new Set();
  let fields = null;
  inputs.lateBody = () => request.body ?? fields;

  const check = async (part) => {
    if (!part) return part;
    fields = fieldsOf(part.fields); // the fields that came before this part
    const fresh = Object.entries(fields).filter(([name]) => !seen.has(name));
    if (part.type === 'field') fresh.push([part.fieldname, part.value]);
    for (const [name] of fresh) seen.add(name);
    try {
      for (const finding of detect.scanJson(Object.fromEntries(fresh))) inputs.handle(finding);
      if (part.file) {
        const buffer = await peek(part.file);
        judge([{ fieldname: part.fieldname, originalname: part.filename, mimetype: part.mimetype, buffer }]);
      }
    } catch (blocked) {
      part.file?.resume(); // let the rest of the request through, unread
      throw blocked;
    }
    return part;
  };
  const { file, files, parts } = request;
  const each = (original) => async function* watched(...args) {
    for await (const part of original.apply(this, args)) yield check(part);
  };
  if (typeof file === 'function') request.file = async function watchedFile(...args) { return check(await file.apply(this, args)); };
  if (typeof files === 'function') request.files = each(files);
  if (typeof parts === 'function') request.parts = each(parts);
}

/**
 * Node runs a request's "data" and "end" listeners outside the request's context, so a query made in one
 * would not be checked. This runs them inside it. onBlocked: called when a listener's call was refused.
 */
function keepContext(req, inputs, run, onBlocked) {
  const { emit } = req;
  if (typeof emit !== 'function') return;
  req.emit = function emitInRequest(...args) {
    const send = () => emit.apply(this, args);
    try {
      return current() ? send() : run(inputs, send);
    } catch (error) {
      if (!inputs.blocked || error?.finding !== inputs.blocked) throw error;
      onBlocked();
      return true;
    }
  };
}

module.exports = { DEFAULT_MAX_BODY, BINARY, MULTIPART, textFacts, readBody, watchParts, keepContext };
