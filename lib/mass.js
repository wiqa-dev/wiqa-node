'use strict';
// Mass assignment: the app saves the request body as it came (User.create(req.body),
// Object.assign(user, req.body), $set: req.body), so a client adds a field the form never had,
// {"role": "admin"} or {"isAdmin": true} or {"balance": 99999}, and the database stores it.
//
// Judged where the write happens: a privileged field (role, admin flags, verified flags, balance and
// credit, plan and tier, permissions, owner) is written with the very value the request sent for it.
// When the app sets the field itself (role: 'user' after spreading the body), the written value is the
// app's, not the user's, and nothing fires. Admins (setUser(id, {admin: true})) are never flagged.
// Logged by default; massAssignment: 'block' refuses the write in block mode.
const { isDeepStrictEqual } = require('node:util');
const { isPlainObject, harmless } = require('./context');
const { values } = require('./arrays');

// Fields that decide who a user is and what they may do. Ids (userId, ownerId) are left to the IDOR check.
const PRIVILEGED = new Set([
  'role', 'roles', 'admin', 'isadmin', 'superuser', 'issuperuser', 'staff', 'isstaff', 'moderator',
  'ismoderator', 'permission', 'permissions', 'privileges', 'accesslevel', 'verified', 'isverified',
  'emailverified', 'phoneverified', 'approved', 'isapproved', 'balance', 'credit', 'credits', 'wallet',
  'plan', 'tier', 'accounttype', 'usertype', 'subscription',
]);
const MAX_DEPTH = 3;
const MODES = ['log', 'block', 'off'];

/** role, is_admin, isAdmin, "IsAdmin" -> one spelling */
const plain = (key) => String(key).toLowerCase().replace(/[_\-\s]/g, '');
const isPrivileged = (key) => PRIVILEGED.has(plain(key));

/** Privileged fields the request body sent: [[plainName, value]], at the top and in nested objects. */
function sentFields(body) {
  const out = [];
  const walk = (node, depth) => {
    if (!isPlainObject(node) || depth > MAX_DEPTH) return;
    for (const [key, value] of Object.entries(node)) {
      if (isPrivileged(key) && value !== undefined && value !== null && value !== '') out.push([plain(key), value]);
      if (isPlainObject(value)) walk(value, depth + 1);
    }
  };
  walk(body, 0);
  return out;
}

const BOOLEAN = { true: ['1', 't', 'true'], false: ['0', 'f', 'false'] };
const same = (a, b) => a === b
  || (typeof a === 'boolean' && typeof b !== 'object' && BOOLEAN[a].includes(String(b).toLowerCase()))
  || (typeof b === 'boolean' && typeof a !== 'object' && BOOLEAN[b].includes(String(a).toLowerCase())) || (typeof a !== 'object' && typeof b !== 'object' && String(a) === String(b))
  || (typeof a === 'object' && typeof b === 'object' && isDeepStrictEqual(a, b));

const MANY_FIELDS = 1000;

/** The privileged fields this request sent. The body is read at the write, since it may be parsed after wiqa ran. */
function fieldsOf(inputs) {
  let late;
  try { late = typeof inputs.lateBody === 'function' ? inputs.lateBody() : undefined; } catch { late = undefined; }
  const body = late ?? inputs.massBody;
  const cached = inputs.massFieldsCache;
  // a big body is read again only when one of its fields changed; a small one always, whatever changed inside
  const parts = isPlainObject(body) ? Object.values(body) : [];
  if (!cached || cached.body !== body || parts.length < MANY_FIELDS || parts.length !== cached.parts.length
    || parts.some((part, i) => part !== cached.parts[i])) {
    inputs.massFieldsCache = { body, parts, fields: sentFields(body) };
  }
  return [...inputs.massFieldsCache.fields, ...(inputs.massPairs || []).filter(([k]) => isPrivileged(k)).map(([k, v]) => [plain(k), v])];
}

function enabled(inputs) {
  return Boolean(inputs && inputs.massAssignment !== 'off' && !inputs.admin && fieldsOf(inputs).length);
}

/** Fields of a MongoDB insert/replace document or an update ($set, $setOnInsert, or a plain doc). */
function writtenInDocument(doc, depth = 0, out = []) {
  if (!isPlainObject(doc) || depth > MAX_DEPTH) return out;
  for (const [key, value] of Object.entries(doc)) {
    if (key === '$set' || key === '$setOnInsert') writtenInDocument(value, depth + 1, out);
    else if (key.startsWith('$')) continue;
    else {
      const leaf = key.includes('.') ? key.slice(key.lastIndexOf('.') + 1) : key;
      if (isPrivileged(leaf)) out.push([plain(leaf), value]);
      if (isPlainObject(value)) writtenInDocument(value, depth + 1, out);
    }
  }
  return out;
}

/** The privileged field a write takes from the request, or null. written: [[plainName, value]] */
function match(inputs, written) {
  for (const [name, value] of written) {
    for (const [sentName, sentValue] of fieldsOf(inputs)) {
      if (name === sentName && same(value, sentValue)) return name;
    }
  }
  return null;
}

const unquote = (name) => name.trim().replace(/^[`"[]|[`"\]]$/g, '').split('.').pop();
const literal = (text) => (/^'.*'$/s.test(text) ? text.slice(1, -1).replaceAll("''", "'") : text);

/** Top-level items of a VALUES list, quotes respected. */
function items(list) {
  return list.match(/'(?:[^']|'')*'|[^,]+/g)?.map((x) => x.trim()) || [];
}

/**
 * [[column, value]] an INSERT or UPDATE writes, each value read from the bound parameters ($1, ?,
 * :name) or from the literal in the text. INSERT INTO t (a, b) VALUES ($1, 'x') / UPDATE t SET a = ?, b = 'x'
 */
function columnValues(sql, params) {
  const text = String(sql);
  const list = Array.isArray(params) ? params : [];
  const named = params && typeof params === 'object' && !Array.isArray(params) ? params : {};
  let next = 0;
  const valueOf = (item) => {
    if (/^\$\d+$/.test(item)) return list[Number(item.slice(1)) - 1];
    if (item === '?') return list[next++];
    if (/^[:@$][A-Za-z_]\w*$/.test(item)) return named[item.slice(1)] ?? named[item];
    return literal(item);
  };
  const insert = /^\s*(?:insert|replace)\s+(?:or\s+\w+\s+)?into\s+[^(]+\(([^)]*)\)\s*values\s*\(((?:'(?:[^']|'')*'|[^)])*)\)/i.exec(text);
  if (insert) {
    const columns = insert[1].split(',').map(unquote);
    const values = items(insert[2]);
    return columns.map((c, i) => [c, values[i] === undefined ? undefined : valueOf(values[i])]);
  }
  const update = /^\s*update\s+\S+\s+set\s+([\s\S]*?)(?:\s+where\s|\s+returning\s|$)/i.exec(text);
  if (update) {
    return [...update[1].matchAll(/([`"[]?[\w.]+[`"\]]?)\s*=\s*('(?:[^']|'')*'|[^,\s]+)/g)].map((m) => [unquote(m[1]), valueOf(m[2])]);
  }
  return [];
}

/** A SQL write that stores a privileged value from the request, or null. */
const checkSql = harmless('checkSql', function checkSql(inputs, sql, params) {
  if (!enabled(inputs) || typeof sql !== 'string' || !/^\s*(insert|replace|update)\b/i.test(sql)) return null;
  const written = columnValues(sql, params).filter(([c]) => isPrivileged(c)).map(([c, v]) => [plain(c), v]);
  const name = match(inputs, written.filter(([, v]) => v !== undefined));
  return name ? { kind: 'mass-assignment', location: 'sql', detail: name } : null;
});

/** A MongoDB write that stores a privileged value from the request. */
const checkDocument = harmless('checkDocument', function checkDocument(inputs, doc, location) {
  if (!enabled(inputs)) return null;
  const docs = Array.isArray(doc) ? values(doc) : [doc];
  for (const one of docs) {
    const name = match(inputs, writtenInDocument(one));
    if (name) return { kind: 'mass-assignment', location, detail: name };
  }
  return null;
});

/** Report it: logged, or refused (thrown) when massAssignment is 'block' and the engine is in block mode. */
function raise(inputs, finding) {
  if (!finding) return;
  if (inputs.massAssignment === 'block') { inputs.handle(finding); return; }
  if (inputs.warn) inputs.warn(finding);
}

module.exports = { MODES, sentFields, checkSql, checkDocument, raise, columnValues, isPrivileged };
