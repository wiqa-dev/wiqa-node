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

module.exports = { normalizeInternalHosts, htmlRule };
