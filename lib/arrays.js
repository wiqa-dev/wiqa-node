'use strict';

// Small arrays stay on the usual fast path. Huge form indexes must not make us walk holes.
const values = (array) => array.length <= 1024 ? array : Object.values(array);

// JSON's hole padding is unbounded. Keep the indexes and length when comparing large arrays.
function json(value) {
  const made = new WeakSet();
  return JSON.stringify(value, (_key, node) => {
    if (!Array.isArray(node) || node.length <= 1024 || made.has(node)) return node;
    const entries = Object.entries(node);
    made.add(entries);
    return { wiqaArrayLength: node.length, entries };
  });
}

module.exports = { values, json };
