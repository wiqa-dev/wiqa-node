'use strict';
// Helpers the adapters share: reading a URL, and taking over a Node response once a call was blocked.

function splitUrl(url = '/') {
  const at = url.indexOf('?');
  const path = at === -1 ? url : url.slice(0, at);
  const queryPairs = at === -1 ? [] : [...new URLSearchParams(url.slice(at + 1))];
  return { path, queryPairs };
}

function sendNode(res, response) {
  res.writeHead(response.status, response.headers);
  res.end(response.body);
}

const { MAX_INSPECTED_ERROR_BODY } = require('../response');
const redirect = require('../redirect');

const SETTINGS = ['access-control-allow-origin', 'access-control-allow-credentials', 'set-cookie']; // what headerWarnings judges

/**
 * Wraps a Node response for one request:
 *   * once a hook blocked a call, whatever the app sends (its 500 page, or a 200 after it caught the
 *     error) is replaced by the 403. Nothing changes if the response had already started;
 *   * a 5xx answer is held until its body is complete (up to 256 KB) and checked for leaked internals;
 *     in block mode a leaky one is replaced by a plain 500 with a reference;
 *   * cookies and CORS headers are checked once per process.
 */
function guardResponse(res, engine, state) {
  const { writeHead, write, end } = res;
  let replacement = null;
  let decided = false;
  let held = null; // {head: args, chunks: [args], size} while a 5xx body is being collected

  const replace = (self, response) => {
    replacement = response;
    held = null;
    for (const name of self.getHeaderNames()) self.removeHeader(name);
    writeHead.call(self, response.status, response.headers);
  };
  let redirectChecked = false;
  /** Before the head goes out: a Location the user chose on another site (open redirect). */
  const checkRedirect = (self, args) => {
    if (redirectChecked || !state.inputs || self.headersSent) return;
    redirectChecked = true;
    const extra = args.find((a, i) => i > 0 && a && typeof a === 'object');
    const location = redirect.locationIn(extra) ?? self.getHeader('location');
    if (location !== undefined) redirect.inspect(location, state.inputs, engine.redirectHosts);
  };
  const blockedNow = (self) => state.inputs?.blocked && !self.headersSent && !replacement;
  const release = (self) => {
    const { head, chunks } = held;
    held = null;
    writeHead.apply(self, head);
    for (const args of chunks) write.apply(self, args);
  };
  /** First time the status is known: check settings, and start holding a 5xx body. */
  const decide = (self, args) => {
    if (decided) return false;
    decided = true;
    const status = typeof args[0] === 'number' ? args[0] : self.statusCode;
    const extra = args.find((a, i) => i > 0 && a && typeof a === 'object');
    const settings = [];
    for (const name of SETTINGS) {
      const value = self.getHeader(name);
      if (Array.isArray(value)) for (const one of value) settings.push([name, one]);
      else if (value !== undefined) settings.push([name, value]);
    }
    if (settings.length || extra) engine.checkSettings(settings, state.https, state.path, extra);
    if (status >= 500) {
      held = { head: args.length ? args : [status], chunks: [], size: 0 };
      return true;
    }
    return false;
  };

  res.writeHead = function guardedWriteHead(...args) {
    checkRedirect(this, args);
    if (blockedNow(this)) { replace(this, engine.blockedResponse(state.inputs.blocked, state.ref)); return this; }
    if (replacement) return this;
    if (held) { held.head = args; return this; }
    if (decide(this, args)) return this;
    return writeHead.apply(this, args);
  };
  res.write = function guardedWrite(...args) {
    checkRedirect(this, []);
    if (blockedNow(this)) replace(this, engine.blockedResponse(state.inputs.blocked, state.ref));
    if (!replacement && !decided && !this.headersSent) decide(this, []);
    const callback = typeof args.at(-1) === 'function' ? args.at(-1) : null;
    // nothing goes out now, and code that waits for the callback before it goes on must not wait for the end
    if (callback && (replacement || held)) queueMicrotask(() => callback.call(this));
    if (replacement) return true;
    if (held) {
      held.chunks.push(callback ? args.slice(0, -1) : args);
      held.size += args[0] ? Buffer.byteLength(args[0]) : 0;
      if (held.size > MAX_INSPECTED_ERROR_BODY) release(this); // too big to judge: pass it on
      return true;
    }
    return write.apply(this, args);
  };
  res.end = function guardedEnd(...args) {
    checkRedirect(this, []);
    if (blockedNow(this)) replace(this, engine.blockedResponse(state.inputs.blocked, state.ref));
    const callback = args.filter((arg) => typeof arg === 'function');
    if (replacement) return end.call(this, replacement.body, ...callback);
    if (!decided && !this.headersSent) decide(this, []);
    if (held) {
      const last = typeof args[0] === 'function' ? [] : args.slice(0, 1).filter((c) => c !== undefined && c !== null);
      const body = Buffer.concat([...held.chunks.map((c) => c[0]), ...last]
        .map((c) => (Buffer.isBuffer(c) ? c : c instanceof Uint8Array ? Buffer.from(c) : Buffer.from(String(c), 'utf8'))));
      if (engine.leakedError(body, state.path, state.ip, state.ref)) {
        replace(this, engine.errorResponse(state.ref));
        return end.call(this, replacement.body, ...callback);
      }
      release(this);
    }
    return end.apply(this, args);
  };
}

module.exports = { splitUrl, sendNode, guardResponse };
