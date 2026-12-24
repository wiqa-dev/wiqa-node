'use strict';
// Find a driver the app installed: from the app's folder first, then from where wiqa sits.
const path = require('node:path');
const { createRequire } = require('node:module');
const { promisify, types } = require('node:util');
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
function patch(obj, name, wrap, { promise = false, callback = false } = {}) {
  const original = obj && obj[name];
  if (typeof original !== 'function' || original[PATCHED]) return false;
  promise ||= types.isAsyncFunction(original);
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
    const monitor = current()?.mode === 'monitor';
    if (!monitor && !promise && !callback) return watched.apply(this, args);
    const before = call;
    const mine = { first: args[0], done: false, threw: false, answer: undefined, error: undefined };
    call = mine;
    try { return watched.apply(this, [...args]); } catch (error) {
      if (mine.threw) throw mine.error;
      if (monitor && !(error instanceof WiqaBlocked)) {
        fault(name, error);
        return mine.done ? mine.answer : original.apply(this, args);
      }
      if (!mine.done) {
        if (callback && error instanceof WiqaBlocked && typeof args.at(-1) === 'function') {
          const cb = args.at(-1);
          queueMicrotask(() => cb.call(this, error));
          return undefined;
        }
        if (typeof promise === 'function' ? promise(args) : promise) return Promise.reject(error);
      }
      throw error;
    } finally { call = before; }
  };
  const descriptors = { ...Object.getOwnPropertyDescriptors(watched), ...Object.getOwnPropertyDescriptors(original) };
  const custom = descriptors[promisify.custom];
  if (typeof custom?.value === 'function') {
    if (custom.value === original) custom.value = wrapped;
    else {
      const holder = { custom: custom.value };
      patch(holder, 'custom', wrap, { promise: true });
      custom.value = holder.custom;
    }
  }
  Object.defineProperties(wrapped, descriptors);
  Object.defineProperty(wrapped, PATCHED, { value: original });
  Object.defineProperty(wrapped, 'name', { value: original.name });
  Object.defineProperty(wrapped, 'length', { value: original.length });
  obj[name] = wrapped;
  return true;
}

module.exports = { load, patch, PATCHED };
