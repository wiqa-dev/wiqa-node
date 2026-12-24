'use strict';
// MongoDB at query level: flags only what the user controlled.
//   nosql-injection: an operator object from the request ({"$ne": ""}) or an operator-named key the user
//                    typed reached the filter/update/pipeline.
//   js-injection: user text inside server-side JavaScript ($where, $function, $accumulator).
//   regex-dos: a user string with nested quantifiers used as a $regex (or new RegExp(userText)).
// Operators the app wrote itself ({age: {$gt: 18}}) never fire. Hooked: the mongodb driver's Collection,
// which Mongoose also uses.
const { isDeepStrictEqual } = require('node:util');
const engine = require('../engine');
const { current, isPlainObject } = require('../context');
const idor = require('../idor');
const stored = require('../stored');
const mass = require('../mass');
const { load, patch, PATCHED } = require('./load');

const MAX_DEPTH = 256;      // the same as the request walk: an operator nested deeper is refused there
const MAX_NODES = 500_000;  // a padded filter cannot push the injected operator past the end of the walk
const MIN_JS_TAINT_LEN = 3;
const JS_OPERATORS = ['$where', '$function', '$accumulator'];
// method -> positions of the query documents among its arguments
const METHODS = {
  find: [0], findOne: [0], countDocuments: [0], count: [0], distinct: [1], aggregate: [0], watch: [0],
  updateOne: [0, 1], updateMany: [0, 1], replaceOne: [0, 1], deleteOne: [0], deleteMany: [0],
  findOneAndUpdate: [0, 1], findOneAndReplace: [0, 1], findOneAndDelete: [0],
};

const stringSet = (inputs) => inputs.derived('string_set', (strings) => new Set(strings));

function sameAsSent(node, inputs) {
  return inputs.operatorValues.some((sent) => sent === node || isDeepStrictEqual({ ...sent }, { ...node })
    || JSON.stringify(sent) === JSON.stringify(node));
}

function patternText(value) {
  if (typeof value === 'string') return value;
  if (value instanceof RegExp) return value.source;
  if (value && typeof value === 'object' && typeof value.pattern === 'string') return value.pattern; // BSONRegExp
  return null;
}

function riskyUserRegex(pattern, inputs) {
  return pattern !== null && stringSet(inputs).has(pattern) && engine.regexRisk(pattern);
}

function jsHasUserText(value, inputs) {
  const code = value && typeof value === 'object' ? value.body : value;
  if (typeof code !== 'string') return false;
  return inputs.strings.some((s) => s.length >= MIN_JS_TAINT_LEN && code.includes(s));
}

/** Findings for one query document given what the user sent. */
function check(spec, inputs, location) {
  const found = new Map();
  let count = 0;
  const hit = (kind, detail) => { if (!found.has(`${kind}|${detail}`)) found.set(`${kind}|${detail}`, { kind, location, detail }); };
  const scan = (node, depth) => {
    count += 1;
    if (depth > MAX_DEPTH || count > MAX_NODES || node === null || node === undefined) return;
    if (Array.isArray(node)) { node.forEach((item) => scan(item, depth + 1)); return; }
    if (isPlainObject(node) && !(node instanceof RegExp) && !node._bsontype) {
      const operators = Object.keys(node).filter((k) => k.startsWith('$'));
      if (operators.length && sameAsSent(node, inputs)) hit('nosql-injection', operators[0]);
      for (const [key, value] of Object.entries(node)) {
        if (key.startsWith('$') && stringSet(inputs).has(key)) hit('nosql-injection', key);
        if (JS_OPERATORS.includes(key) && jsHasUserText(value, inputs)) hit('js-injection', key);
        if (key === '$regex') { if (riskyUserRegex(patternText(value), inputs)) hit('regex-dos', '$regex'); }
        else scan(value, depth + 1);
      }
      return;
    }
    if (typeof node !== 'string' && riskyUserRegex(patternText(node), inputs)) hit('regex-dos', '$regex');
  };
  scan(spec, 0);
  return [...found.values()];
}

const unpatched = (collection, method) => collection[method]?.[PATCHED] || collection[method];

/**
 * Judge records that were read. When the app's projection left the owner out it is fetched: by _id, or, when
 * _id was left out too, by asking the app's own question again (which record is which cannot be told then).
 */
async function checkRead(collection, plan, spec, docs, options) {
  const hidden = docs.filter((doc) => idor.ownerHidden(plan, doc));
  for (const doc of docs) if (!hidden.includes(doc)) idor.mongoCheckDoc(plan, doc);
  if (!hidden.length) return;
  const projection = idor.mongoProjection(plan);
  const known = hidden.every((doc) => doc._id !== undefined);
  const { sort, skip } = (!known && !plan.many && options) || {};
  const filter = known ? { _id: { $in: hidden.map((doc) => doc._id) } } : spec;
  const asked = { ...(projection && { projection }), ...(sort && { sort }), ...(skip && { skip }) };
  const owners = known || plan.many ? await unpatched(collection, 'find').call(collection, filter, asked).toArray()
    : [await unpatched(collection, 'findOne').call(collection, filter, asked)];
  for (const doc of owners) idor.mongoCheckDoc(plan, doc);
}

/** The owners a write would touch, checked before it runs. */
async function checkWrite(collection, plan, spec) {
  const projection = idor.mongoProjection(plan);
  const options = projection ? { projection } : undefined;
  const docs = plan.many ? await unpatched(collection, 'find').call(collection, spec, options).toArray()
    : [await unpatched(collection, 'findOne').call(collection, spec, options)];
  for (const doc of docs) idor.mongoCheckDoc(plan, doc);
}

/** IDOR around one call: look up the owner before a write, or check the document a read returned. */
function withOwnership(plan, collection, args, original) {
  if (plan?.lookup) return checkWrite(collection, plan, args[0]).then(() => original.apply(collection, args));
  const result = original.apply(collection, args);
  if (!plan?.inspectResult || !result || typeof result.then !== 'function') return result;
  return result.then(async (doc) => { if (doc) await checkRead(collection, plan, args[0], [doc], args[1]); return doc; });
}

const WRITES = { updateOne: 1, updateMany: 1, replaceOne: 1, findOneAndUpdate: 1, findOneAndReplace: 1 };
const CURSORS = new Set(['find', 'aggregate']);

/**
 * The documents a cursor hands out: kept for the second-order check, and judged for ownership before the
 * app gets them. for await, forEach, stream() and Mongoose all read through these four methods.
 */
function watchCursor(inputs, cursor, plan, collection, spec) {
  const judge = async (docs) => {
    stored.absorb(inputs, docs);
    if (plan) await checkRead(collection, plan, spec, [docs].flat().filter(Boolean));
  };
  const wrap = (name, wrapper) => {
    const original = cursor[name];
    if (typeof original !== 'function') return;
    try { cursor[name] = wrapper(original); } catch { /* frozen cursor */ }
  };
  for (const name of ['next', 'tryNext', 'toArray']) {
    wrap(name, (original) => function readBack(...args) {
      const out = original.apply(this, args);
      return out && typeof out.then === 'function' ? out.then(async (docs) => { await judge(docs); return docs; }) : out;
    });
  }
  wrap('readBufferedDocuments', (original) => function readBuffered(...args) {
    const docs = original.apply(this, args);
    stored.absorb(inputs, docs);
    if (plan) for (const doc of docs) idor.mongoCheckDoc(plan, doc);
    return docs;
  });
}

/** Documents read back are kept for the second-order check: a promise's value, or a cursor's batches. */
function keepReads(inputs, method, result, plan, collection, spec) {
  if (!result) return result;
  if (typeof result.then === 'function') {
    result.then((doc) => stored.absorb(inputs, doc && doc.value !== undefined && doc.ok !== undefined ? doc.value : doc), () => {});
  } else if (CURSORS.has(method) && typeof result === 'object') watchCursor(inputs, result, plan, collection, spec);
  return result;
}

function guardMethod(method, positions) {
  return (original) => function guarded(...args) {
    const inputs = current();
    if (!inputs) return original.apply(this, args);
    const name = this.collectionName || this.name || '?';
    for (const i of positions) {
      if (args[i] !== undefined && args[i] !== null) {
        for (const finding of check(args[i], inputs, `mongo.${name}.${method}`)) inputs.handle(finding);
      }
    }
    if (WRITES[method] !== undefined) mass.raise(inputs, mass.checkDocument(inputs, args[WRITES[method]], `mongo.${name}.${method}`));
    const plan = idor.mongoBefore(this, method, args[0]);
    return keepReads(inputs, method, withOwnership(plan, this, args, original), plan, this, args[0]);
  };
}

/** insertOne(doc) / insertMany(docs): the documents saved, judged for mass assignment. */
function guardInsert(method) {
  return (original) => function guarded(...args) {
    const inputs = current();
    if (inputs) mass.raise(inputs, mass.checkDocument(inputs, args[0], `mongo.${this.collectionName || this.name || '?'}.${method}`));
    return original.apply(this, args);
  };
}

/** Wrap the query methods of a collection class (the driver's, or a test double). */
function patchCollectionClass(cls) {
  let any = false;
  for (const [method, positions] of Object.entries(METHODS)) {
    any = patch(cls.prototype, method, guardMethod(method, positions)) || any;
  }
  for (const method of ['insertOne', 'insertMany']) any = patch(cls.prototype, method, guardInsert(method)) || any;
  return any;
}

function install() {
  const done = [];
  const drivers = [load('mongodb'), load('mongoose')?.mongo].filter(Boolean);
  for (const driver of new Set(drivers)) {
    if (driver.Collection && patchCollectionClass(driver.Collection)) done.push('mongodb.Collection');
  }
  return done;
}

module.exports = { install, check, patchCollectionClass };
