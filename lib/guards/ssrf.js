'use strict';
// SSRF: a URL or host from the user that makes the server connect inside its own network.
// Fires only when the host being connected to came from the user AND resolves to an address that is
// not public (loopback, private, link-local / cloud metadata, reserved). Judged on the resolved
// address, so 2130706433, 0x7f.1 or a public name pointing at 127.0.0.1 are caught alike.
// Hooked: every TCP connection (net.Socket#connect: http, https, undici, database drivers) and fetch.
const diagnostics = require('node:diagnostics_channel');
const dns = require('node:dns');
const net = require('node:net');
const http = require('node:http');
const http2 = require('node:http2');
const { domainToUnicode } = require('node:url');
const engine = require('../engine');
const { current, harmless, storage, WiqaBlocked } = require('../context');
const { load, patch } = require('./load');

const clean = (host) => String(host).trim().replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();

// what a URL parser drops from a host name, and maps: full-width or circled digits, dots of other scripts
const IGNORED = /[\u00ad\u200b-\u200d\u2060\ufeff\ufe00-\ufe0f]/g;
const normalized = (value) => value.normalize('NFKC').replace(IGNORED, '').replace(/[\u3002\uff61]/g, '.');
const NOT_ASCII = /[^\x00-\x7f]/; // eslint-disable-line no-control-regex

const namedIn = (strings) => new Set(engine.userHosts([...strings, ...strings.filter((s) => NOT_ASCII.test(s)).map(normalized)]));

/** No exemption for the Host header: the client writes it, so "Host: 169.254.169.254" would switch the check off. */
const hostsOf = (inputs) => inputs.derived('user_hosts', (strings) => namedIn(strings.filter((s) => !inputs.headerValues.has(s))));

// The port in every URL of a text, written or meant by its scheme
const PORT = /:\s*(\d+)/g;
const SCHEME_PORT = { 'http:': 80, 'ws:': 80, 'https:': 443, 'wss:': 443, 'ftp:': 21 };
// a full URL after the first word: "see http://127.0.0.1:3000/x"
const QUOTED_URL = /(?!^)(?:https?|wss?|ftp):\/\/\S+/gi;

/**
 * A sentence that quotes a full URL ("it fails at http://127.0.0.1:3000/x") is judged only for a connection to a port it
 * mentions: the app's own call to a service on the same host is not the user's. Any other way to write a host counts for
 * every port, because the app could complete it: the address alone, one without a scheme, a URL the value starts with, or
 * one cut by a tab or a line end, which URL parsers drop.
 */
function onlyMentioned(host, port, inputs) {
  if (!Number(port)) return false;
  const whole = inputs.derived('whole_hosts', (strings) => namedIn(strings.filter((s) => !inputs.headerValues.has(s))
    .map((s) => (/\s/.test(s.trim()) ? s.trim().replace(QUOTED_URL, ' ') : s))));
  if (isNamed(host, whole)) return false;
  const ports = inputs.derived('text_ports', (strings) => {
    const found = new Set();
    for (const s of strings) {
      if (inputs.headerValues.has(s) || !/\s/.test(s.trim())) continue;
      const written = normalized(s).toLowerCase();
      for (const text of new Set([written, written.replace(/[\t\r\n]/g, '')])) {
        for (const [, digits] of text.matchAll(PORT)) found.add(Number(digits));
        for (const [scheme, meant] of Object.entries(SCHEME_PORT)) if (text.includes(scheme)) found.add(meant);
      }
    }
    return found;
  });
  return !ports.has(Number(port));
}

/** Is this host, as a client writes it, one of hosts? */
function isNamed(host, hosts) {
  const name = clean(host);
  if (hosts.has(name)) return true;
  if (net.isIPv6(name)) return hosts.has(clean(new URL(`http://[${name.split('%')[0]}]/`).hostname));
  return name.includes('xn--') && hosts.has(domainToUnicode(name));
}

/**
 * internalHosts: an internal service the owner lets users name ("which printer?"). It passes only for this exact
 * host and port, and only when the user sent the address alone: a URL to it is still judged, because the path
 * and the scheme would then be the user's too.
 */
function declared(host, port, inputs) {
  if (!inputs.internalHosts.size || !inputs.internalHosts.has(`${host}:${Number(port)}`)) return false;
  const inUrls = inputs.derived('url_hosts', (strings) => {
    const urls = strings.filter((s) => !inputs.headerValues.has(s) && !/^\[?[\w.:-]+\]?$/.test(s.trim()));
    return namedIn(urls);
  });
  return !isNamed(host, inUrls);
}

const check = harmless('check', function check(host, addresses, inputs, followed = false, port = 0) {
  if (!inputs || (!followed && !isNamed(host, hostsOf(inputs)))) return;
  if (!followed && (declared(clean(host), port, inputs) || onlyMentioned(host, port, inputs))) return;
  for (const address of addresses) {
    const reason = engine.classify(String(address));
    if (reason) {
      inputs.handle({ kind: 'ssrf', location: 'outbound', detail: reason });
      return;
    }
  }
});

function guardedLookup(lookup, inputs, port) {
  return function wiqaLookup(hostname, options, callback) {
    const cb = typeof options === 'function' ? options : callback;
    const opts = typeof options === 'function' ? {} : options;
    lookup(hostname, opts, (error, address, family) => {
      if (!error) {
        const list = Array.isArray(address) ? address.map((a) => a.address) : [address];
        try { check(hostname, list, inputs, false, port); } catch (blocked) { cb(blocked); return; }
      }
      cb(error, address, family);
    });
  };
}

const opened = new WeakMap(); // socket -> { host, port } it was opened to
const internal = new Map(); // 'host:port' -> the address inside the network undici last reached it at

/** Remembers where a connection goes, inside a request or not: a later request may be given it. */
function remember(socket, opts, second) {
  const first = Array.isArray(opts) ? opts[0] : opts;
  const to = first && typeof first === 'object' ? first : { port: first, host: typeof second === 'string' ? second : undefined };
  if (!to.path) opened.set(socket, { host: clean(to.host || 'localhost'), port: Number(to.port) });
}

function guardConnect(original) {
  return function connect(...args) {
    const inputs = current();
    remember(this, args[0], args[1]);
    if (inputs && hostsOf(inputs).size) {
      const holder = Array.isArray(args[0]) ? args[0] : null; // net's internal normalized form
      const opts = holder ? holder[0] : args[0];
      if (opts && typeof opts === 'object' && !opts.path) {
        const host = opts.host || 'localhost';
        if (net.isIP(clean(host))) check(host, [clean(host)], inputs, false, opts.port);
        else {
          const guarded = { ...opts, lookup: guardedLookup(opts.lookup || dns.lookup, inputs, opts.port) };
          if (holder) holder[0] = guarded; else args[0] = guarded;
        }
      } else if (typeof opts === 'number' || typeof opts === 'string') {
        const host = typeof args[1] === 'string' ? args[1] : 'localhost';
        if (net.isIP(clean(host))) check(host, [clean(host)], inputs, false, opts);
      }
    }
    return original.apply(this, args);
  };
}

const askedBy = new WeakMap(); // http request -> the inputs of the request it was made in
let adding = null; // the http request being made now

function noteRequest(original) {
  return function addRequest(request, ...rest) {
    askedBy.set(request, current());
    const before = adding;
    adding = request;
    try { return original.call(this, request, ...rest); } finally { adding = before; }
  };
}

/**
 * A request that waited in line gets its new connection when another's closes, in that one's context: it is opened in
 * its own. A refusal then has no caller to be thrown at, so it is the request's error.
 */
function inOwnContext(original) {
  return function createSocket(request, options, done) {
    if (adding === request || !askedBy.has(request)) return original.call(this, request, options, done);
    try { return storage.run(askedBy.get(request), () => original.call(this, request, options, done)); } catch (error) {
      if (!(error instanceof WiqaBlocked)) throw error;
      return done(error);
    }
  };
}

/**
 * Every http request is handed its connection here. One that is still open from before is judged now, since nothing
 * connects; a refusal reaches the app as the request's error, as when the name of a new connection is looked up.
 */
function guardSocket(original) {
  return function onSocket(socket, error) {
    const inputs = askedBy.has(this) ? askedBy.get(this) : current();
    const to = socket && opened.get(socket);
    if (!error && inputs && to && socket.remoteAddress) {
      try { check(to.host, [socket.remoteAddress], inputs, false, to.port); } catch (refusal) {
        return original.call(this, socket, refusal);
      }
    }
    return original.call(this, socket, error);
  };
}

/** undici keeps its own connections and tells of each on this channel. Behind a proxy the socket goes to the proxy. */
function noteUndici({ connectParams, socket }) {
  const to = opened.get(socket);
  if (!to || to.host !== clean(connectParams?.hostname || '')) return;
  const key = `${to.host}:${to.port}`;
  let inside = true;
  try { inside = engine.classify(String(socket.remoteAddress)); } catch { /* unknown: judged when a request asks for it */ }
  if (inside) internal.set(key, socket.remoteAddress); else internal.delete(key);
}

/** The address a Client or a Pool was made for: calls on it need not name one. */
function ownOrigin(dispatcher) {
  const key = Object.getOwnPropertySymbols(dispatcher).find((symbol) => symbol.description === 'url');
  return key && dispatcher[key]?.origin;
}

function guardDispatch(original) {
  return function dispatch(options, handler) {
    const inputs = current();
    const origin = options?.origin || ownOrigin(this);
    let url = null;
    try { url = inputs && origin ? new URL(origin) : null; } catch { /* undici reports it */ }
    if (url) {
      const host = clean(url.hostname);
      const port = Number(url.port || (url.protocol === 'https:' ? 443 : 80));
      const address = internal.get(`${host}:${port}`);
      try { if (address) check(host, [address], inputs, false, port); } catch (refusal) {
        if (typeof handler?.onError === 'function') handler.onError(refusal);
        else if (typeof handler?.onResponseError === 'function') handler.onResponseError(null, refusal);
        else throw refusal;
        return false;
      }
    }
    return original.call(this, options, handler);
  };
}

/** An HTTP/2 session is one connection for many requests. */
function guardSession(original) {
  return function connect(...args) {
    const session = original.apply(this, args);
    let url = null;
    try { url = new URL(typeof args[0] === 'string' ? args[0] : args[0].href || `https://${args[0].host || args[0].hostname}:${args[0].port || 443}`); } catch { return session; }
    const { request } = session;
    session.request = function guardedRequest(...given) {
      const inputs = current();
      const address = inputs && !session.destroyed && !session.connecting && session.socket?.remoteAddress;
      if (address) check(clean(url.hostname), [address], inputs, false, Number(url.port || (url.protocol === 'https:' ? 443 : 80)));
      return request.apply(this, given);
    };
    return session;
  };
}

const REDIRECTS = new Set([301, 302, 303, 307, 308]);
const MAX_HOPS = 20;

async function addressesOf(host) {
  return net.isIP(host) ? [host] : dns.promises.lookup(host, { all: true }).then((r) => r.map((a) => a.address), () => []);
}

/**
 * fetch(userUrl) follows redirects inside undici, where the next hop's host never came from the user: a public
 * page that answers 302 Location: http://169.254.169.254/ would reach the metadata service. When the first host
 * is the user's, wiqa follows the redirects itself and judges every hop's address.
 */
function guardFetch(original) {
  return async function fetch(input, init) {
    const inputs = current();
    if (!inputs || !hostsOf(inputs).size) return original.call(this, input, init);
    const isRequest = typeof input === 'object' && input !== null && !(input instanceof URL) && 'url' in input;
    let url = null;
    try { url = new URL(isRequest ? input.url : input); } catch { return original.call(this, input, init); }
    const host = clean(url.hostname);
    if (!isNamed(host, hostsOf(inputs))) return original.call(this, input, init);
    const portOf = (url) => Number(url.port || (url.protocol === 'https:' ? 443 : 80));
    const allowed = declared(host, portOf(url), inputs) ? `${host}:${portOf(url)}` : null;
    check(host, await addressesOf(host), inputs, false, portOf(url));
    const mode = (init && init.redirect) || (isRequest && input.redirect) || 'follow';
    if (mode !== 'follow' || isRequest) return original.call(this, input, init);

    let options = { ...init, redirect: 'manual' };
    for (let hop = 0; hop < MAX_HOPS; hop += 1) {
      const response = await original.call(this, url, options);
      const location = response.headers.get('location');
      if (!REDIRECTS.has(response.status) || !location) return response;
      let next;
      try {
        next = new URL(location, url);
        const nextHost = clean(next.hostname);
        if (`${nextHost}:${portOf(next)}` !== allowed) check(nextHost, await addressesOf(nextHost), inputs, true);
      } finally {
        // A manually followed response is never handed to the app. Release its connection too.
        try { await response.body?.cancel(); } catch { /* the peer already closed */ }
      }
      const method = String(options.method || 'GET').toUpperCase();
      if (response.status === 303 || ((response.status === 301 || response.status === 302) && method === 'POST')) {
        options = { ...options, method: 'GET', body: undefined };
      }
      if (next.origin !== url.origin && options.headers) {
        const headers = new Headers(options.headers); // never carry credentials to another origin
        headers.delete('authorization'); headers.delete('cookie');
        options = { ...options, headers };
      }
      url = next;
    }
    throw new TypeError('fetch failed: too many redirects');
  };
}

function install() {
  const done = [];
  if (patch(net.Socket.prototype, 'connect', guardConnect)) done.push('net.Socket.connect');
  patch(http.Agent.prototype, 'addRequest', noteRequest);
  patch(http.Agent.prototype, 'createSocket', inOwnContext);
  if (patch(http.ClientRequest.prototype, 'onSocket', guardSocket)) done.push('http.ClientRequest.onSocket');
  if (patch(http2, 'connect', guardSession)) done.push('http2.connect');
  const undici = load('undici');
  if (undici) diagnostics.subscribe('undici:client:connected', noteUndici);
  for (const name of ['Client', 'Pool', 'Agent']) {
    if (patch(undici?.[name]?.prototype, 'dispatch', guardDispatch)) done.push(`undici.${name}`);
  }
  if (typeof globalThis.fetch === 'function' && patch(globalThis, 'fetch', guardFetch)) done.push('fetch');
  return done;
}

module.exports = { install, check, hostsOf, guardFetch };
