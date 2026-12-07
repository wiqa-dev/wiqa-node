'use strict';
// Cross-site requests (CSRF): another site making a signed-in user's browser change something here.
//
// The browser says where a request comes from (Sec-Fetch-Site, Origin). A finding needs all of:
//   * a method that changes things: POST, PUT, PATCH, DELETE;
//   * the browser sent this site's cookies and no Authorization header (a token in a header is never
//     added by the browser on its own);
//   * the browser itself said the request came from another site, and that site is not trusted.
// Never judged: server-to-server calls and webhooks (no cookies, no Sec-Fetch-Site), mobile apps,
// requests between your own subdomains (same-site), "Origin: null", and old browsers that send neither.
// By default findings are only logged; crossSite: 'block' stops them once the logs show no false alarm.

const UNSAFE_METHODS = ['POST', 'PUT', 'PATCH', 'DELETE'];
const CROSS_SITE_MODES = ['off', 'log', 'block'];

function hostOf(value) {
  const v = String(value).trim().toLowerCase();
  if (v.includes('://')) {
    try { return new URL(v).hostname.replace(/^\[|\]$/g, ''); } catch { return ''; }
  }
  return v.split(':', 1)[0].replace(/^\[|\]$/g, '');
}

/** Approximate registrable domain: the last two labels (app.shop.com and api.shop.com are one site). */
function siteOf(host) {
  const labels = host.split('.');
  return labels.length >= 2 ? labels.slice(-2).join('.') : host;
}

const normalizeOrigins = (origins) => new Set((origins || []).map(hostOf).filter(Boolean));

/** headers: lower-case names. */
function check(method, headers, trusted) {
  if (!UNSAFE_METHODS.includes(String(method).toUpperCase()) || !headers.cookie || headers.authorization) return null;
  const origin = String(headers.origin || '');
  const originHost = origin && origin !== 'null' ? hostOf(origin) : '';
  if (originHost && trusted.has(originHost)) return null;
  const fetchSite = String(headers['sec-fetch-site'] || '').toLowerCase();
  if (fetchSite) {
    return fetchSite === 'cross-site' ? { kind: 'cross-site-request', location: 'browser', detail: 'cross-site' } : null;
  }
  if (!originHost) return null; // old browser or not a browser: nothing reliable to judge by
  const own = hostOf(headers.host || '');
  if (own && siteOf(originHost) !== siteOf(own)) return { kind: 'cross-site-request', location: 'browser', detail: 'foreign-origin' };
  return null;
}

module.exports = { check, normalizeOrigins, CROSS_SITE_MODES };
