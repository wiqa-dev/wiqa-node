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
const { writtenColumns } = require('./sql-write');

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

/** The same text for objects that hold the same, another for others: -0 is not 0. What cannot be written out shares ''. */
function outline(value) {
  const sorted = (_key, part) => {
    if (typeof part === 'string') return `s${part}`;
    if (Object.is(part, -0)) return 'z';
    return isPlainObject(part) ? Object.fromEntries(Object.entries(part).sort(([a], [b]) => (a < b ? -1 : 1))) : part;
  };
  try { return JSON.stringify(value, sorted) ?? ''; } catch { return ''; }
}

/**
 * The values sent for one field, looked up instead of compared one by one: a request may spell one field in
 * thousands of ways. Text and numbers are equal when they read the same, 1 and "true" are what true is stored as.
 */
class Sent {
  constructor() { this.texts = new Set(); this.lower = new Set(); this.flags = new Set(); this.objects = new Map(); }

  add(value) {
    if (typeof value === 'object') {
      const key = outline(value);
      if (!this.objects.has(key)) this.objects.set(key, []);
      this.objects.get(key).push(value);
      return;
    }
    if (typeof value === 'boolean') this.flags.add(value);
    this.texts.add(String(value));
    this.lower.add(String(value).toLowerCase());
  }

  has(value) {
    if (typeof value === 'object') {
      return this.objects.size > 0 && (this.objects.get(outline(value)) ?? []).some((one) => isDeepStrictEqual(one, value));
    }
    if (typeof value === 'boolean' && BOOLEAN[value].some((text) => this.lower.has(text))) return true;
    return this.texts.has(String(value))
      || [...this.flags].some((flag) => BOOLEAN[flag].includes(String(value).toLowerCase()));
  }
}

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

/** What the request sent for each privileged field: name -> Sent. */
function sentBy(inputs) {
  const sent = new Map();
  for (const [name, value] of fieldsOf(inputs)) {
    if (!sent.has(name)) sent.set(name, new Sent());
    sent.get(name).add(value);
  }
  return sent;
}

/** The privileged field a write takes from the request, or null. written: [[plainName, value]] */
function match(sent, written) {
  return written.find(([name, value]) => sent.get(name)?.has(value))?.[0] ?? null;
}

/** A SQL write that stores a privileged value from the request, or null. */
const checkSql = harmless('checkSql', function checkSql(inputs, sql, params) {
  if (typeof sql !== 'string' || !/^\s*(insert|replace|update)\b/i.test(sql) || !enabled(inputs)) return null; // the cheap question first
  const written = writtenColumns(sql, params).filter(([c]) => isPrivileged(c)).map(([c, v]) => [plain(c), v]);
  const name = written.length ? match(sentBy(inputs), written.filter(([, v]) => v !== undefined)) : null;
  return name ? { kind: 'mass-assignment', location: 'sql', detail: name } : null;
});

/** A MongoDB write that stores a privileged value from the request. */
const checkDocument = harmless('checkDocument', function checkDocument(inputs, doc, location) {
  if (!enabled(inputs)) return null;
  const docs = Array.isArray(doc) ? values(doc) : [doc];
  const sent = sentBy(inputs);
  for (const one of docs) {
    const name = match(sent, writtenInDocument(one));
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

module.exports = { MODES, sentFields, checkSql, checkDocument, raise, isPrivileged };
