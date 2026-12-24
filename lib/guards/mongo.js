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
    if (Array.isArray(node)) { Object.values(node).forEach((item) => scan(item, depth + 1)); return; }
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

/** IDOR around one call: look up the owner before a write, or check the document a read returned. */
function withOwnership(collection, method, args, original) {
  const plan = idor.mongoBefore(collection, method, args[0]);
  if (!plan) return original.apply(collection, args);
  if (plan.lookup) {
    const findOne = collection.findOne?.[PATCHED] || collection.findOne;
    const projection = idor.mongoProjection(plan);
    return (async () => {
      const doc = await findOne.call(collection, args[0], projection ? { projection } : undefined);
      idor.mongoCheckDoc(plan, doc);
      return original.apply(collection, args);
    })();
  }
  const result = original.apply(collection, args);
  if (!plan.inspectResult || !result || typeof result.then !== 'function') return result;
  return result.then((doc) => { idor.mongoCheckDoc(plan, doc); return doc; });
}

const WRITES = { updateOne: 1, updateMany: 1, replaceOne: 1, findOneAndUpdate: 1, findOneAndReplace: 1 };
const CURSORS = new Set(['find', 'aggregate']);

/** Documents read back are kept for the second-order check: a promise's value, or a cursor's batches. */
function keepReads(inputs, method, result) {
  if (!result) return result;
  if (typeof result.then === 'function') {
    result.then((doc) => stored.absorb(inputs, doc && doc.value !== undefined && doc.ok !== undefined ? doc.value : doc), () => {});
    return result;
  }
  if (CURSORS.has(method) && typeof result === 'object') {
    for (const read of ['toArray', 'next']) {
      const original = result[read];
      if (typeof original !== 'function') continue;
      try {
        result[read] = function readBack(...args) {
          const out = original.apply(this, args);
          if (out && typeof out.then === 'function') out.then((docs) => stored.absorb(inputs, docs), () => {});
          return out;
        };
      } catch { /* frozen cursor */ }
    }
  }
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
    return keepReads(inputs, method, withOwnership(this, method, args, original));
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
