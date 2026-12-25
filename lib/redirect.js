'use strict';
// Open redirect: the app sends the visitor to an address the request chose, on another site.
// A link to the real site (bank.com/login?next=https://evil.com) then lands the victim on the attacker's
// copy of it, or hands an OAuth code to it. Judged on the Location header the app is about to send:
//   * other-site: the address leads to a host that is neither this site nor one the app allowed
//     (redirectHosts), and that host name is something the user typed. The browser's reading of the
//     address is used, so //evil.com, /\evil.com, https:/\evil.com, tabs and new lines inside the
//     address, and https://bank.com@evil.com are all seen as evil.com.
//   * script-scheme: the user's text turned the address into javascript:, data: or vbscript:.
// Redirects the app builds itself (to its login page, to a payment provider it names) never fire.
const { harmless } = require('./context');
const { WiqaBlocked } = require('./context');

const STRIPPED = /[\t\n\r]/g; // browsers drop these anywhere in a URL
const SCRIPT_SCHEMES = new Set(['javascript:', 'data:', 'vbscript:']);
const MIN_HOST_TEXT = 3;

/** The address the way a browser reads it: what it strips, and \ read as / for web addresses. */
function asBrowser(location) {
  const text = String(location).replace(STRIPPED, '');
  let [start, end] = [0, text.length]; // spaces and control characters are dropped at both ends
  while (start < end && text[start] <= ' ') start += 1;
  while (end > start && text[end - 1] <= ' ') end -= 1;
  return text.slice(start, end).replaceAll('\\', '/');
}

const hostOf = (value) => String(value || '').split(',')[0].trim().toLowerCase();

/** The site's own host names: the Host header and the host a proxy says the visitor asked for. */
function ownHosts(headers = {}) {
  const hosts = new Set();
  for (const value of [headers.host, headers['x-forwarded-host']]) {
    const host = hostOf(value);
    if (!host) continue;
    hosts.add(host);
    hosts.add(host.replace(/:\d+$/, ''));
  }
  return hosts;
}

/** redirectHosts: ['pay.example.com', '.example.com'] (a leading dot allows every subdomain). */
function normalizeHosts(list = []) {
  return list.map((h) => String(h).trim().toLowerCase()).filter(Boolean);
}

function allowedHost(host, allowed) {
  return allowed.some((rule) => (rule.startsWith('.') ? host === rule.slice(1) || host.endsWith(rule) : host === rule));
}

/** The finding for one Location value, or null. */
function judge(location, inputs, allowed = []) {
  if (location === undefined || location === null || !inputs) return null;
  const read = asBrowser(Array.isArray(location) ? location[0] : location);
  if (!read) return null;
  const named = inputs.ownHosts || ownHosts(inputs.hostHeaders);
  const own = named.size ? named : new Set(['localhost']);
  let url;
  try { url = new URL(read, `http://${[...own][0]}/`); } catch { return null; }
  const typed = inputs.derived('redirect_strings', (strings) => strings
    // nobody can choose the headers of a visitor: back to the page they came from is no trap
    .filter((s) => !inputs.headerValues.has(s)).map((s) => asBrowser(s).toLowerCase()));
  if (SCRIPT_SCHEMES.has(url.protocol)) {
    if (typed.some((s) => s.includes(url.protocol))) return { kind: 'open-redirect', location: 'response', detail: 'script-scheme' };
    return null;
  }
  const host = url.hostname.toLowerCase();
  if (!host || own.has(host) || own.has(url.host.toLowerCase()) || allowedHost(host, allowed)) return null;
  if (host.length < MIN_HOST_TEXT || !typed.some((s) => s.includes(host))) return null;
  return { kind: 'open-redirect', location: 'response', detail: 'other-site' };
}

/**
 * Report a redirect the user chose. In block mode the request is marked blocked so the response is
 * replaced by the 403; nothing is thrown here, because this runs inside the framework's own send code.
 */
const inspect = harmless('inspect', function inspect(location, inputs, allowed) {
  const finding = judge(location, inputs, allowed);
  if (!finding) return false;
  try {
    inputs.handle(finding);
  } catch (error) {
    if (!(error instanceof WiqaBlocked)) throw error;
  }
  return Boolean(inputs.blocked);
});

/** The Location among a header object, a Headers instance or a raw [name, value, ...] list. */
function locationIn(headers) {
  if (!headers || typeof headers !== 'object') return undefined;
  if (typeof headers.get === 'function') return headers.get('location') ?? undefined;
  if (Array.isArray(headers)) {
    for (let i = 0; i + 1 < headers.length; i += 2) if (String(headers[i]).toLowerCase() === 'location') return headers[i + 1];
    return undefined;
  }
  for (const [name, value] of Object.entries(headers)) if (name.toLowerCase() === 'location') return value;
  return undefined;
}

module.exports = { judge, inspect, ownHosts, normalizeHosts, locationIn, asBrowser };
