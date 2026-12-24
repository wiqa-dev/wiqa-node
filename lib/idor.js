'use strict';
// IDOR (broken object-level access): a user opening a record that belongs to someone else.
//
// A request is never judged by its ids alone. Walking 1050, 1051 ... 1056 is normal when those orders
// are yours, so sequences are not a signal. Ownership is. A finding needs all of:
//   1. the app said who the user is:     wiqa.setUser(user.id)            (in its auth middleware)
//   2. the app said what "owned" means:  wiqa.ownedBy('orders', 'ownerId')
//   3. the user named the record:        its id is in the URL path or in an id-like field (orderId, ids...)
//   4. the record that came back is owned by someone else, and is not shared.
// Admins (setUser(id, {admin: true})), team access ({also: [teamId]}) and public records (sharedIf) never
// fire. Requests where setUser was not called (anonymous endpoints) are not checked.
// Covered: MongoDB driver and Mongoose (reads, writes, bulkWrite, aggregate by its first $match stages, and
// any query that filters on another user's owner value), Prisma (../prisma.js) and Sequelize (afterFind).
const { current, isPlainObject } = require('./context');
const { values: occupied } = require('./arrays');

const MONGO_WRITE_ONE = ['updateOne', 'replaceOne', 'deleteOne', 'findOneAndUpdate', 'findOneAndReplace', 'findOneAndDelete'];
const MONGO_READ_ONE = ['findOne'];

const collectionRules = new Map();
const tableRules = new Map(); // SQL tables by lower-case name, see ./sql-owner.js

const isSequelizeModel = (t) => typeof t === 'function' && typeof t.addHook === 'function' && 'primaryKeyAttribute' in t;
const mongooseCollection = (t) => (typeof t === 'function' && t.collection?.collectionName) || null;

/**
 * Declare that records of `target` belong to the user in `field`.
 * target: a MongoDB collection name ('orders'), a Mongoose model, or a Sequelize model.
 * options.sharedIf: record => boolean; true means everyone may open it (a public project, a listing).
 * options.sql: target is a SQL table: statements written by hand that name one of its records are checked too.
 * options.monitor: only log this rule's findings, even in block mode. Start new rules this way for a week.
 */
function ownedBy(target, field = 'ownerId', { sharedIf = null, monitor = false, sql = false } = {}) {
  declared = true;
  const rule = Object.freeze({ field, sharedIf, monitor });
  if (typeof target === 'string') {
    if (sql) tableRules.set(target.split('.').pop().toLowerCase(), rule); else collectionRules.set(target, rule);
    return;
  }
  const name = mongooseCollection(target);
  if (name) { collectionRules.set(name, rule); return; }
  if (isSequelizeModel(target)) { watchSequelize(target, rule); return; }
  throw new TypeError('wiqa.ownedBy: target must be a collection name, a Mongoose model or a Sequelize model');
}

/**
 * Tell wiqa who is making this request. Call it where the app authenticates the user.
 * also: other owner values this user may open (company, team, parent account). admin: skip the checks.
 * Outside a request it does nothing.
 */
function setUser(userId, { also = [], admin = false } = {}) {
  const inputs = current();
  if (!inputs || userId === null || userId === undefined) return;
  everSet = true;
  inputs.userSet = true;
  inputs.admin = Boolean(admin);
  inputs.owners = new Set([userId, ...also].filter((v) => v !== null && v !== undefined).map(String));
}

const clearRules = () => { collectionRules.clear(); tableRules.clear(); declared = false; everSet = false; unasked = 0; };

// ownedBy without setUser protects nothing, and nothing else would show it
const ENOUGH_REQUESTS = 100;
let declared = false;
let everSet = false;
let unasked = 0;
function checked(inputs) {
  if (!inputs) return false;
  if (inputs.userSet) return !inputs.admin;
  if (declared && !everSet && !inputs.noUser) {
    inputs.noUser = true;
    unasked += 1;
    if (unasked === ENOUGH_REQUESTS) {
      process.emitWarning(`wiqa: ownedBy is set, but ${ENOUGH_REQUESTS} requests used the database and none of them called `
        + 'wiqa.setUser(id), so no record has been checked. Call it where the app signs the user in (if these visitors had no account, all is well).');
    }
  }
  return false;
}

const plainValue = (v) => v !== null && v !== undefined && typeof v !== 'boolean' && !Array.isArray(v) && !isPlainObject(v);
const isNamed = (values, inputs) => [...values].some((v) => plainValue(v) && inputs.idValues.has(String(v)));

/** One record that came back: is it someone else's, and did the user ask for it by id? */
function checkRecord(rule, owner, record, named, inputs, location) {
  if (!named || owner === null || owner === undefined || inputs.owners.has(String(owner))) return [];
  if (rule.sharedIf) {
    try { if (rule.sharedIf(record)) return []; } catch { return []; } // a broken sharedIf must not block
  }
  return [{ kind: 'idor', location, detail: 'other-owner' }];
}

function emit(rule, findings, inputs) {
  for (const finding of findings) {
    if (rule.monitor) {
      const key = `${finding.kind}|${finding.location}|${finding.detail}`;
      if (!inputs.seen.has(key)) { inputs.seen.add(key); inputs.note(finding); } // logged, never blocked
    } else inputs.handle(finding);
  }
}

// ---------- MongoDB ----------

/** Top-level equality fields of a filter, including inside $and and {$eq: v}. */
function filterFields(spec) {
  const pairs = [];
  if (!isPlainObject(spec)) return pairs;
  for (const [key, raw] of Object.entries(spec)) {
    if (key === '$and' && Array.isArray(raw)) occupied(raw).forEach((part) => pairs.push(...filterFields(part)));
    else if (!key.startsWith('$')) pairs.push([key, isPlainObject(raw) && '$eq' in raw ? raw.$eq : raw]);
  }
  return pairs;
}

/** Checks that need no database access; returns what to do around the call, or null. */
const RECORD_KEY = /^(_id|id|uuid|pk)$/;
const MONGO_MANY = ['find', 'updateMany', 'deleteMany', 'aggregate'];
const valuesOf = (raw) => (isPlainObject(raw) && Array.isArray(raw.$in) ? occupied(raw.$in) : [raw]);

/** The fields inside $or, also under $and: any of them may be how the user named the record. */
function orFields(spec) {
  if (!isPlainObject(spec)) return [];
  const branches = Array.isArray(spec.$or) ? occupied(spec.$or) : [];
  const nested = Array.isArray(spec.$and) ? occupied(spec.$and) : [];
  return [...branches.flatMap((part) => [...filterFields(part), ...orFields(part)]), ...nested.flatMap(orFields)];
}

/**
 * For a call that touches many records, only the record's own id counts: a list by a parent's id (the
 * comments of a post, the orders of a customer) normally holds other people's records.
 */
function mongoBefore(collection, method, spec, where = null) {
  const inputs = current();
  if (!checked(inputs) || !collectionRules.size) return null;
  const name = collection.collectionName || collection.name || '?';
  const rule = collectionRules.get(name);
  if (!rule) return null;
  const location = where || `mongo.${name}.${method}`;
  const fields = filterFields(spec);
  const ownerValues = fields.filter(([k]) => k === rule.field).map(([, v]) => v);
  if (ownerValues.length) {
    if (ownerValues.every((v) => plainValue(v) && inputs.owners.has(String(v)))) return null; // scoped to this user
    if (isNamed(ownerValues, inputs)) emit(rule, [{ kind: 'idor', location, detail: 'other-owner-filter' }], inputs);
    return null;
  }
  const either = orFields(spec);
  // {$or: [{ownerId: me}, {sharedWith: me}]}: the app asked the ownership question itself
  if (either.some(([k, v]) => k === rule.field && valuesOf(v).some((one) => inputs.owners.has(String(one))))) return null;
  const many = MONGO_MANY.includes(method);
  const candidates = [...fields, ...either].filter(([k]) => !many || RECORD_KEY.test(k));
  const values = candidates.flatMap(([, v]) => valuesOf(v));
  if (!isNamed(values, inputs)) return null;
  return {
    rule, location, many,
    lookup: MONGO_WRITE_ONE.includes(method) || (many && method !== 'find' && method !== 'aggregate'),
    inspectResult: MONGO_READ_ONE.includes(method),
    keys: many ? [...new Set(candidates.map(([k]) => k))] : [],
    allNamed: values.every((v) => isNamed([v], inputs)),
  };
}

/** The records an aggregate starts from: its $match stages up to the first stage of another kind. */
function pipelineFilter(pipeline) {
  if (!Array.isArray(pipeline)) return null;
  const parts = occupied(pipeline);
  const end = parts.findIndex((stage) => !isPlainObject(stage?.$match));
  const matches = parts.slice(0, end === -1 ? undefined : end).map((stage) => stage.$match);
  return matches.length ? { $and: matches } : null;
}

/** Among many records: did the user name this one? A key the app did not read back counts only if all were named. */
function namedRecord(plan, doc, inputs) {
  if (!plan.many) return true;
  return plan.keys.some((key) => (doc[key] === undefined ? plan.allNamed : isNamed([doc[key]], inputs)));
}

/** True when the app's projection left the owner out, so it has to be fetched to be judged. */
const ownerHidden = (plan, doc) => Boolean(doc && typeof doc === 'object' && !(plan.rule.field in doc));

function mongoCheckDoc(plan, doc) {
  const inputs = current();
  if (!checked(inputs) || !doc || typeof doc !== 'object') return;
  emit(plan.rule, checkRecord(plan.rule, doc[plan.rule.field], doc, namedRecord(plan, doc, inputs), inputs, plan.location), inputs);
}

const mongoProjection = (plan) => (plan.rule.sharedIf ? undefined
  : Object.fromEntries([plan.rule.field, ...plan.keys].map((key) => [key, 1])));

// ---------- Sequelize ----------

function watchSequelize(model, rule) {
  const named = typeof model.getTableName === 'function' ? model.getTableName() : model.name;
  const table = String(named?.tableName ?? named);
  const location = `sql.${table}`;
  const columnOf = (attribute) => model.rawAttributes?.[attribute]?.field || attribute;
  // Model.update() and Model.destroy() load no records, so their statement is judged
  if (model.rawAttributes) {
    tableRules.set(table.toLowerCase(), Object.freeze({ ...rule, field: columnOf(rule.field), key: columnOf(model.primaryKeyAttribute), model: true }));
  }
  model.addHook('afterFind', 'wiqa-idor', (result) => {
    const inputs = current();
    if (!checked(inputs) || !result) return;
    for (const record of Array.isArray(result) ? occupied(result) : [result]) {
      const get = (key) => (typeof record.get === 'function' ? record.get(key) : record[key]);
      emit(rule, checkRecord(rule, get(rule.field), record, isNamed([get(model.primaryKeyAttribute)], inputs), inputs, location), inputs);
    }
  });
}

module.exports = {
  ownedBy, setUser, clearRules, checkRecord, ownerHidden, mongoBefore, mongoCheckDoc, mongoProjection, filterFields, pipelineFilter,
  MONGO_WRITE_ONE, tableRules, checked, isNamed, emit,
};
