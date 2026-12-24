'use strict';
// Find a driver the app installed: from the app's folder first, then from where wiqa sits.
const path = require('node:path');
const { createRequire } = require('node:module');
const { current, fault, WiqaBlocked } = require('../context');

const requirers = [createRequire(path.join(process.cwd(), 'index.js')), require];
const PATCHED = Symbol.for('wiqa.patched');

function load(name) {
  for (const r of requirers) {
    try { return r(name); } catch { /* not installed here */ }
  }
  return null;
}

/**
 * Wrap obj[name] once with wrap(original). Returns true when it was wrapped now.
 *
 * In monitor mode wiqa must never change what the app sees, not even by a mistake of its own: when the wrapper throws
 * something the original did not, the app gets the original's answer (the original is called if it was not yet).
 */
function patch(obj, name, wrap) {
  const original = obj && obj[name];
  if (typeof original !== 'function' || original[PATCHED]) return false;
  let call = null; // the one being made now: what follows is synchronous
  const watched = wrap(function followed(...args) {
    if (!call || args[0] !== call.first) return original.apply(this, args); // a question of wiqa's own
    const mine = call;
    try {
      mine.answer = original.apply(this, args);
      mine.done = true;
      return mine.answer;
    } catch (error) { mine.error = error; mine.threw = true; throw error; }
  });
  const wrapped = function guarded(...args) {
    if (new.target) return Reflect.construct(watched, args, new.target);
    if (current()?.mode !== 'monitor') return watched.apply(this, args);
    const before = call;
    const mine = { first: args[0], done: false, threw: false, answer: undefined, error: undefined };
    call = mine;
    try { return watched.apply(this, [...args]); } catch (error) {
      if (error instanceof WiqaBlocked || (mine.threw && mine.error === error)) throw error;
      fault(name, error);
      if (mine.threw) throw mine.error;
      return mine.done ? mine.answer : original.apply(this, args);
    } finally { call = before; }
  };
  Object.defineProperties(wrapped, Object.getOwnPropertyDescriptors(watched));
  Object.defineProperty(wrapped, PATCHED, { value: original });
  Object.defineProperty(wrapped, 'name', { value: original.name });
  obj[name] = wrapped;
  return true;
}

module.exports = { load, patch, PATCHED };
