'use strict';
// Find a driver the app installed: from the app's folder first, then from where wiqa sits.
const path = require('node:path');
const { createRequire } = require('node:module');

const requirers = [createRequire(path.join(process.cwd(), 'index.js')), require];
const PATCHED = Symbol.for('wiqa.patched');

function load(name) {
  for (const r of requirers) {
    try { return r(name); } catch { /* not installed here */ }
  }
  return null;
}

/** Wrap obj[name] once with wrap(original). Returns true when it was wrapped now. */
function patch(obj, name, wrap) {
  const original = obj && obj[name];
  if (typeof original !== 'function' || original[PATCHED]) return false;
  const wrapped = wrap(original);
  Object.defineProperty(wrapped, PATCHED, { value: original });
  Object.defineProperty(wrapped, 'name', { value: original.name });
  obj[name] = wrapped;
  return true;
}

module.exports = { load, patch, PATCHED };
