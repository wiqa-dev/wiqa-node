'use strict';
// What the owner declares as wanted, so that it is not reported. Both lists are exact and empty by default;
// wiqa never adds to them by itself.

/** ['10.0.0.5:6379', 'db.internal:5432', '[::1]:9000'] as a Set of 'host:port'. */
function normalizeInternalHosts(list) {
  return new Set([...list].map((entry) => {
    const match = /^(\[[0-9a-f:.]+\]|[^:/\s@?#]+):(\d{1,5})$/i.exec(String(entry).trim());
    if (!match) throw new Error(`internalHosts entries look like 'host:port', got ${entry}`);
    return `${match[1].replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase()}:${Number(match[2])}`;
  }));
}

function segments(path) {
  const text = String(path);
  let end = text.length;
  while (text[end - 1] === '/') end -= 1;
  return text.slice(0, end).split('/');
}
/** 'blocks[2].html', 'blocks[2][html]' and 'blocks.html' name the same field. */
const fieldPath = (key) => key.replace(/\[\d*\]/g, '').replace(/\[([^[\]]+)\]/g, '.$1');

/** {'/admin/posts': ['content'], '/posts/*': ['blocks.html']}: '*' stands for one part of the path. */
function htmlRule(fields) {
  const rules = Object.entries(fields || {}).map(([route, names]) => {
    if (!route.startsWith('/') || !Array.isArray(names)) {
      throw new Error("htmlFields looks like {'/admin/posts': ['content']}");
    }
    return [segments(route), new Set(names)];
  });
  return (path, finding) => {
    if (!rules.length || finding.kind !== 'xss' || !finding.location.startsWith('body.')) return false;
    const field = fieldPath(finding.location.slice('body.'.length));
    const parts = segments(path);
    return rules.some(([route, names]) => names.has(field) && route.length === parts.length
      && route.every((part, i) => (part === '*' ? parts[i] !== '' : part === parts[i])));
  };
}

// Checks that refuse a request, so that one path can be spared them. The rest only ever logs.
const REFUSING = ['brute-force', 'command-injection', 'cross-site-request', 'error-leak', 'idor', 'js-injection', 'malicious-upload',
  'mass-assignment', 'nosql-injection', 'nosql-operator', 'open-redirect', 'oversized-input', 'path-traversal', 'regex-dos',
  'second-order-injection', 'sql-injection', 'ssrf', 'template-injection', 'unsafe-deserialization', 'xml-external-entity', 'xss'];

/** '/منتجات' arrives percent-encoded; ASCII that arrives so was written in another way than declared. */
const encoded = (part) => (/^[\x00-\x7f]*$/.test(part) ? part : encodeURIComponent(part));
/** One part of a path that stands for '*': nothing a server or a proxy could read as more than one part. */
function onePart(part) {
  let text;
  try { text = decodeURIComponent(part); } catch { return false; }
  return text !== '' && text !== '.' && text !== '..' && !/[/\\%;?#\x00-\x1f]/.test(text);
}
const parts = (path) => (path.length > 1 && path.endsWith('/') ? path.slice(0, -1) : path).split('/');

/**
 * {'/webhooks/github': 'monitor', '/admin/posts/*': ['xss']}: on that path everything, or the named checks, is only logged.
 * Returns path -> {monitor, kinds} or null. A path written in any other way than declared is not the declared one.
 */
function pathRules(paths) {
  const rules = Object.entries(paths || {}).map(([route, what]) => {
    const kinds = Array.isArray(what) ? what : [];
    if (!route.startsWith('/') || !(what === 'monitor' || kinds.length)) {
      throw new Error(`paths looks like {'/webhooks/github': 'monitor', '/admin/posts/*': ['xss']}, got ${route}`);
    }
    const unknown = kinds.find((kind) => !REFUSING.includes(kind));
    if (unknown !== undefined) throw new Error(`paths: there is no check '${unknown}' to turn off. The checks are ${REFUSING.join(', ')}`);
    return { route: parts(route), monitor: what === 'monitor', kinds };
  });
  if (!rules.length) return () => null;
  return (path) => {
    const given = parts(String(path));
    const found = rules.filter(({ route }) => route.length === given.length
      && route.every((part, i) => (part === '*' ? onePart(given[i]) : part === given[i] || encoded(part) === given[i])));
    return found.length ? { monitor: found.some((rule) => rule.monitor), kinds: new Set(found.flatMap((rule) => rule.kinds)) } : null;
  };
}

/**
 * Whether this path is spared the finding. A form written so that parsers read it in different ways is not a file somebody
 * wants: what else it holds is unknown, so it is refused all the same.
 */
const spares = (eased, { kind, detail }) => Boolean(eased?.has(kind)) && !(kind === 'malicious-upload' && UNREAD.has(detail));
const UNREAD = new Set(['malformed', 'unreadable']);

module.exports = { spares, UNREAD, pathRules, REFUSING, normalizeInternalHosts, htmlRule };
