'use strict';
// Reading a request body the app has not read yet: whole, before the handler, for a plain http server; and
// part by part for @fastify/multipart when the app streams its uploads.
const http = require('node:http');
const { current, collect, harmless } = require('../context');
const detect = require('../detect');
const { Scan } = require('../engine');
const { fromFormData, newScan, verdict, findingOf } = require('../upload');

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
      head: over ? Buffer.concat(held.filter(Boolean).slice(0, HEAD)).toString('utf8', 0, HEAD) : '',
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

const JSON_LINES = /ndjson|json-?lines|json-seq/i;
const PARSED = /json|x-www-form-urlencoded|text\/plain/i;
const HEAD = 65_536; // of a big body, looked at to tell one JSON document from anything else

/** Could JSON.parse read the whole body that starts like this? A line that is JSON by itself is one of many (NDJSON). */
function startsOneJson(head) {
  const text = head.replace(/^\uFEFF/, '').trimStart();
  if (!text) return head.length > 0;
  if (text[0] !== '{' && text[0] !== '[') return false;
  const end = text.indexOf('\n');
  if (end < 0) return true;
  try { JSON.parse(text.slice(0, end)); return !text.slice(end).trim(); } catch { return true; }
}

/**
 * A body over maxBody. JSON (whatever the header calls it, since apps parse it anyway), forms and plain text are refused
 * in block mode: padding must never hide a payload. A big CSV or XML file is an ordinary import, so it goes on, and
 * the log says it was not read.
 */
const tooLarge = (type, head) => (!type || (PARSED.test(type) && !JSON_LINES.test(type)) || startsOneJson(head)
  ? { oversized: 'body-over-maxBody' } : { uninspected: 'body-over-maxBody' });

/** What the engine should know about a body that is not a form with files: {facts, release}. */
async function readBody(req, maxBody) {
  const type = String(req.headers['content-type'] || '');
  const nothing = { facts: {}, release() {} };
  if (!bodyAhead(req) || BINARY.test(type) || MULTIPART.test(type)) return nothing;
  const big = Number(req.headers['content-length']) > maxBody;
  if (big && tooLarge(type, '').oversized) return { ...nothing, facts: tooLarge(type, '') };
  const { over, buffer, head, release } = await holdBody(req, big ? HEAD : maxBody);
  return { facts: over ? tooLarge(type, head) : textFacts(buffer.toString('utf8'), type), release };
}

/** A body of any size for a fetch handler: a stream that judges what it passes on. */
function watchedStream(body, type, inputs) {
  const scan = new Scan(['multipart', type]);
  const reader = body.getReader();
  const drain = async () => { try { while (!(await reader.read()).done); } catch { /* the client left */ } };
  return new ReadableStream({
    async pull(controller) {
      const { done, value } = await reader.read();
      try { takeEvents(done ? scan.finish() : scan.push(value), inputs); } catch (refusal) {
        scan.close();
        drain(); // read to its end: servers answer a request once its body was taken
        throw refusal;
      }
      if (done) controller.close(); else controller.enqueue(value);
    },
    cancel(reason) { scan.close(); return reader.cancel(reason); },
  });
}

// ---------- uploads, judged piece by piece before the app gets them ----------

/** A multipart body some parser can read. Which boundary it names is the engine's to say: see multipart.rs. */
const hasBoundary = (type) => MULTIPART.test(type) && /boundary/i.test(type);

/** What a piece of a multipart body revealed: text fields and file names join the request, findings are handled. */
const takeEvents = harmless('takeEvents', function takeEvents(events, inputs) {
  const fields = [];
  for (const [type, name, value] of events) {
    if (type === 'field') fields.push([name, value]);
    else if (type === 'file') fields.push([`${name}.filename`, value]);
    else if (type === 'finding') inputs.handle(findingOf(name, value));
    else inputs.handle({ kind: 'oversized-input', location: 'body', detail: 'too-much-text' });
  }
  if (!fields.length) return;
  inputs.merge(collect({ formPairs: fields }));
  (inputs.massPairs ||= []).push(...fields);
  inputs.handleAll(detect.scanForm(fields));
});

/**
 * Puts a check between a stream and whoever reads it. check(piece) sees each piece first (null at the end) and
 * throws to refuse it; the reader never gets that piece or anything after it.
 */
function gate(stream, check, refuse) {
  const { push } = stream;
  let refused = false;
  const allowed = (piece) => {
    try { check(piece); return true; } catch (error) {
      refused = true;
      refuse(error);
      return false;
    }
  };
  // pieces that came in before us: taken out, judged, put back
  const early = stream.readableLength ? stream.read() : null;
  if (early !== null) {
    if (!allowed(early)) return;
    stream.unshift(early);
  }
  if (stream._readableState?.ended) { allowed(null); return; }
  stream.push = function judged(piece, encoding) {
    if (refused) return true; // swallowed, so that the rest of the request can drain
    const bytes = typeof piece === 'string' ? Buffer.from(piece, encoding) : piece;
    return allowed(bytes) ? push.call(this, piece, encoding) : true;
  };
}

/**
 * A multipart body on its way to the app's own parser, whatever that is (multer, busboy, formidable...) and
 * whatever its size. answer(): sends the 403.
 */
function watchUpload(req, res, inputs, answer) {
  const type = String(req.headers['content-type'] || '');
  if (!hasBoundary(type) || !(req instanceof http.IncomingMessage) || req.body !== undefined
    || req.readableDidRead || req.complete) return false;
  const scan = new Scan(['multipart', type]);
  gate(req, (piece) => takeEvents(piece ? scan.push(piece) : scan.finish(), inputs), (error) => {
    scan.close();
    if (error?.finding !== inputs.blocked) throw error;
    // The rest of the upload is thrown away, and then comes the answer: a server that answers and closes while
    // the client is still sending resets the connection, and the client never sees why.
    const refuse = () => {
      res.shouldKeepAlive = false; // the connection ends with this answer
      // the app's parser would wait for the rest forever, so for it the request fails with the refusal
      res.once('finish', () => setImmediate(() => req.destroy(error)));
      answer();
    };
    if (req.complete) { refuse(); return; }
    req.push = function thrownAway(piece) { if (piece === null) refuse(); return true; };
  });
  return true;
}

// ---------- @fastify/multipart ----------

const ANSWER_AFTER = 200;

/** Judges a part's file while the app reads it: a refused file fails the app's read. */
function watchFile(part, inputs, answer) {
  const { file } = part;
  const upload = { field: part.fieldname, filename: part.filename, contentType: part.mimetype };
  inputs.merge(collect({ formPairs: [[`${part.fieldname}.filename`, part.filename]] }));
  const scan = newScan(upload);
  let failure = null;
  gate(file, (piece) => {
    const finding = verdict(piece ? scan.push(piece) : scan.finish());
    if (finding) inputs.handle(finding);
  }, (error) => {
    scan.close();
    failure = error;
    file.on('error', () => {}); // the app may listen to none, and an error nobody hears ends the process
    file.destroy(error);
    setTimeout(answer, ANSWER_AFTER).unref(); // for an app that did not notice (file.pipe() tells it nothing)
  });
  if (failure) throw failure;
}

/** Watches request.file(), files() and parts(); saveRequestFiles() reads through parts(). */
function watchParts(request, inputs, answer) {
  if (typeof request.isMultipart !== 'function' || !request.isMultipart() || request.body) return;
  const seen = new WeakSet();
  const fields = Object.create(null);
  const grouped = new Map();
  inputs.lateBody = () => request.body ?? fields;

  const check = async (part, streamed = false) => {
    if (!part) return part;
    const fresh = [];
    const delta = new Map();
    const take = (field) => {
      if (!field || field.type !== 'field' || seen.has(field)) return;
      seen.add(field);
      const { fieldname: name, value } = field;
      const group = grouped.get(name) || [];
      group.push(value);
      grouped.set(name, group);
      fields[name] = group.length === 1 ? value : group;
      const added = delta.get(name) || [];
      added.push(value);
      delta.set(name, added);
      fresh.push([name, value]);
    };
    // parts() hands out every field. file() and files() only hand out files.
    if (!streamed) for (const field of Object.values(part.fields || {})) {
      for (const one of Array.isArray(field) ? Object.values(field) : [field]) take(one);
    }
    take(part);
    try {
      const body = Object.fromEntries([...delta].map(([name, values]) => [name, values.length === 1 ? values[0] : values]));
      if (fresh.length) {
        inputs.merge(collect({ body }));
        (inputs.massPairs ||= []).push(...fresh);
      }
      inputs.handleAll(detect.scanJson(body));
      if (part.file) watchFile(part, inputs, answer);
    } catch (blocked) {
      if (part.file && !part.file.destroyed) part.file.resume(); // let the rest of the request through, unread
      throw blocked;
    }
    return part;
  };
  const { file, files, parts } = request;
  const each = (original, streamed) => async function* watched(...args) {
    for await (const part of original.apply(this, args)) yield check(part, streamed);
  };
  if (typeof file === 'function') request.file = async function watchedFile(...args) { return check(await file.apply(this, args)); };
  if (typeof files === 'function') request.files = each(files);
  if (typeof parts === 'function') request.parts = each(parts, true);
}

/**
 * Node runs a request's "data" and "end" listeners outside the request's context, so a query made in one
 * would not be checked. This runs them inside it. onBlocked: called when a listener's call was refused.
 */
function keepContext(req, inputs, run, onBlocked) {
  const { emit } = req;
  if (typeof emit !== 'function') return;
  req.emit = function emitInRequest(...args) {
    if (this.listenerCount(args[0]) === 0) return emit.apply(this, args); // nobody to call: most events of most requests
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

module.exports = { DEFAULT_MAX_BODY, BINARY, MULTIPART, textFacts, readBody, watchParts, watchUpload, watchedStream, hasBoundary, tooLarge, HEAD, keepContext };
