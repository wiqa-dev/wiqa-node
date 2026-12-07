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
    hosts.delete(inputs.ownHost);
    return hosts;
  });
}

function check(host, addresses, inputs) {
  if (!inputs || !hostsOf(inputs).has(clean(host))) return;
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

function guardFetch(original) {
  return async function fetch(input, init) {
    const inputs = current();
    if (inputs && hostsOf(inputs).size) {
      let url = null;
      try { url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url); } catch { /* fetch will reject */ }
      const host = url && clean(url.hostname);
      if (host && hostsOf(inputs).has(host)) {
        const addresses = net.isIP(host) ? [host]
          : await dns.promises.lookup(host, { all: true }).then((r) => r.map((a) => a.address), () => []);
        check(host, addresses, inputs);
      }
    }
    return original.call(this, input, init);
  };
}

function install() {
  const done = [];
  if (patch(net.Socket.prototype, 'connect', guardConnect)) done.push('net.Socket.connect');
  if (typeof globalThis.fetch === 'function' && patch(globalThis, 'fetch', guardFetch)) done.push('fetch');
  return done;
}

module.exports = { install, check, hostsOf };
