'use strict';
// SSRF: a URL or host from the user that makes the server connect inside its own network.
// Fires only when the host being connected to came from the user AND resolves to an address that is
// not public (loopback, private, link-local / cloud metadata, reserved). Judged on the resolved
// address, so 2130706433, 0x7f.1 or a public name pointing at 127.0.0.1 are caught alike.
// Hooked: every TCP connection (net.Socket#connect: http, https, undici, database drivers) and fetch.
const dns = require('node:dns');
const net = require('node:net');
const engine = require('../engine');
const { current } = require('../context');
const { patch } = require('./load');

const clean = (host) => String(host).trim().replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();

function hostsOf(inputs) {
  return inputs.derived('user_hosts', (strings) => {
    const hosts = new Set(engine.userHosts(strings.filter((s) => !inputs.headerValues.has(s))));
    for (const host of [...hosts]) {
      // the WHATWG URL parser rewrites 2130706433 or 0x7f.1 as 127.0.0.1 before connecting
      try {
        hosts.add(clean(new URL(`http://${net.isIPv6(host) ? `[${host}]` : host}/`).hostname));
      } catch { /* not a host the URL parser accepts */ }
    }
    // No exemption for the Host header: the client writes it, so "Host: 169.254.169.254" would switch the
    // check off. The app's own public domain resolves to a public address and is never blocked anyway.
    return hosts;
  });
}

function check(host, addresses, inputs, followed = false) {
  if (!inputs || (!followed && !hostsOf(inputs).has(clean(host)))) return;
  for (const address of addresses) {
    const reason = engine.classify(String(address));
    if (reason) {
      inputs.handle({ kind: 'ssrf', location: 'outbound', detail: reason });
      return;
    }
  }
}

function guardedLookup(lookup, inputs) {
  return function wiqaLookup(hostname, options, callback) {
    const cb = typeof options === 'function' ? options : callback;
    const opts = typeof options === 'function' ? {} : options;
    lookup(hostname, opts, (error, address, family) => {
      if (!error) {
        const list = Array.isArray(address) ? address.map((a) => a.address) : [address];
        try { check(hostname, list, inputs); } catch (blocked) { cb(blocked); return; }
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
        if (net.isIP(clean(host))) check(host, [clean(host)], inputs);
        else {
          const guarded = { ...opts, lookup: guardedLookup(opts.lookup || dns.lookup, inputs) };
          if (holder) holder[0] = guarded; else args[0] = guarded;
        }
      } else if (typeof opts === 'number' || typeof opts === 'string') {
        const host = typeof args[1] === 'string' ? args[1] : 'localhost';
        if (net.isIP(clean(host))) check(host, [clean(host)], inputs);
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
    if (!hostsOf(inputs).has(host)) return original.call(this, input, init);
    check(host, await addressesOf(host), inputs);
    const mode = (init && init.redirect) || (isRequest && input.redirect) || 'follow';
    if (mode !== 'follow' || isRequest) return original.call(this, input, init);

    let options = { ...init, redirect: 'manual' };
    for (let hop = 0; hop < MAX_HOPS; hop += 1) {
      const response = await original.call(this, url, options);
      const location = response.headers.get('location');
      if (!REDIRECTS.has(response.status) || !location) return response;
      const next = new URL(location, url);
      const nextHost = clean(next.hostname);
      check(nextHost, await addressesOf(nextHost), inputs, true);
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
