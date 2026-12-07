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
// Covered: MongoDB driver and Mongoose (findOne, findOneAnd*, updateOne, replaceOne, deleteOne, and any
// query that filters on another user's owner value) and Sequelize models (afterFind).
const { current, isPlainObject } = require('./context');

const MONGO_WRITE_ONE = ['updateOne', 'replaceOne', 'deleteOne', 'findOneAndUpdate', 'findOneAndReplace', 'findOneAndDelete'];
const MONGO_READ_ONE = ['findOne'];

const collectionRules = new Map();

const isSequelizeModel = (t) => typeof t === 'function' && typeof t.addHook === 'function' && 'primaryKeyAttribute' in t;
const mongooseCollection = (t) => (typeof t === 'function' && t.collection?.collectionName) || null;

/**
 * Declare that records of `target` belong to the user in `field`.
 * target: a MongoDB collection name ('orders'), a Mongoose model, or a Sequelize model.
 * options.sharedIf: record => boolean; true means everyone may open it (a public project, a listing).
 * options.monitor: only log this rule's findings, even in block mode. Start new rules this way for a week.
 */
function ownedBy(target, field = 'ownerId', { sharedIf = null, monitor = false } = {}) {
  const rule = Object.freeze({ field, sharedIf, monitor });
  if (typeof target === 'string') { collectionRules.set(target, rule); return; }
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
  inputs.userSet = true;
  inputs.admin = Boolean(admin);
  inputs.owners = new Set([userId, ...also].filter((v) => v !== null && v !== undefined).map(String));
}

const clearRules = () => collectionRules.clear();
const checked = (inputs) => Boolean(inputs && inputs.userSet && !inputs.admin);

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
    if (key === '$and' && Array.isArray(raw)) raw.forEach((part) => pairs.push(...filterFields(part)));
    else if (!key.startsWith('$')) pairs.push([key, isPlainObject(raw) && '$eq' in raw ? raw.$eq : raw]);
  }
  return pairs;
}

/** Checks that need no database access; returns what to do around the call, or null. */
function mongoBefore(collection, method, spec) {
  const inputs = current();
  if (!checked(inputs) || !collectionRules.size) return null;
  const name = collection.collectionName || collection.name || '?';
  const rule = collectionRules.get(name);
  if (!rule) return null;
  const location = `mongo.${name}.${method}`;
  const fields = filterFields(spec);
  const ownerValues = fields.filter(([k]) => k === rule.field).map(([, v]) => v);
  if (ownerValues.length) {
    if (ownerValues.every((v) => inputs.owners.has(String(v)))) return null; // scoped to this user
    if (isNamed(ownerValues, inputs)) emit(rule, [{ kind: 'idor', location, detail: 'other-owner-filter' }], inputs);
    return null;
  }
  if (!isNamed(fields.map(([, v]) => v), inputs)) return null;
  return { rule, location, lookup: MONGO_WRITE_ONE.includes(method), inspectResult: MONGO_READ_ONE.includes(method) };
}

function mongoCheckDoc(plan, doc) {
  const inputs = current();
  if (!checked(inputs) || !doc || typeof doc !== 'object') return;
  emit(plan.rule, checkRecord(plan.rule, doc[plan.rule.field], doc, true, inputs, plan.location), inputs);
}

const mongoProjection = (plan) => (plan.rule.sharedIf ? undefined : { [plan.rule.field]: 1 });

// ---------- Sequelize ----------

function watchSequelize(model, rule) {
  const location = `sql.${typeof model.getTableName === 'function' ? String(model.getTableName()) : model.name}`;
  model.addHook('afterFind', 'wiqa-idor', (result) => {
    const inputs = current();
    if (!checked(inputs) || !result) return;
    for (const record of Array.isArray(result) ? result : [result]) {
      const get = (key) => (typeof record.get === 'function' ? record.get(key) : record[key]);
      emit(rule, checkRecord(rule, get(rule.field), record, isNamed([get(model.primaryKeyAttribute)], inputs), inputs, location), inputs);
    }
  });
}

module.exports = {
  ownedBy, setUser, clearRules, checkRecord, mongoBefore, mongoCheckDoc, mongoProjection, filterFields,
  MONGO_WRITE_ONE,
};
