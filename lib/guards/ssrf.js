'use strict';
// SSRF: a URL or host from the user that makes the server connect inside its own network.
// Fires only when the host being connected to came from the user AND resolves to an address that is
// not public (loopback, private, link-local / cloud metadata, reserved). Judged on the resolved
// address, so 2130706433, 0x7f.1 or a public name pointing at 127.0.0.1 are caught alike.
// Hooked: every TCP connection (net.Socket#connect: http, https, undici, database drivers) and fetch.
const dns = require('node:dns');
const net = require('node:net');
const { domainToUnicode } = require('node:url');
const engine = require('../engine');
const { current, harmless } = require('../context');
const { patch } = require('./load');

const clean = (host) => String(host).trim().replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();

// what a URL parser drops from a host name, and maps: full-width or circled digits, dots of other scripts
const IGNORED = /[\u00ad\u200b-\u200d\u2060\ufeff\ufe00-\ufe0f]/g;
const normalized = (value) => value.normalize('NFKC').replace(IGNORED, '').replace(/[\u3002\uff61]/g, '.');
const NOT_ASCII = /[^\x00-\x7f]/; // eslint-disable-line no-control-regex

const namedIn = (strings) => new Set(engine.userHosts([...strings, ...strings.filter((s) => NOT_ASCII.test(s)).map(normalized)]));

/** No exemption for the Host header: the client writes it, so "Host: 169.254.169.254" would switch the check off. */
const hostsOf = (inputs) => inputs.derived('user_hosts', (strings) => namedIn(strings.filter((s) => !inputs.headerValues.has(s))));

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
  if (!followed && declared(clean(host), port, inputs)) return;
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

function guardConnect(original) {
  return function connect(...args) {
    const inputs = current();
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
  if (typeof globalThis.fetch === 'function' && patch(globalThis, 'fetch', guardFetch)) done.push('fetch');
  return done;
}

module.exports = { install, check, hostsOf, guardFetch };
