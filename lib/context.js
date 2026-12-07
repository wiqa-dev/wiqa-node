'use strict';
// Per-request record of what the user sent, so the hooks on databases, commands, files and outbound
// connections can tell user input from the app's own values. Outside a request there is no record and
// every hook does nothing.
const { AsyncLocalStorage } = require('node:async_hooks');

const MAX_STRINGS = 2_000;
const MAX_STRING_LEN = 10_000;
const MAX_OPERATOR_VALUES = 200;
const MAX_DEPTH = 32;
const TRACKED_HEADERS = ['user-agent', 'referer'];
const BRACKET_OPERATOR = /\[\s*(\$[A-Za-z]+)\s*\]/;

const storage = new AsyncLocalStorage();

class WiqaBlocked extends Error {
  constructor(finding) {
    super(`blocked by wiqa: ${finding.kind} at ${finding.location}`);
    this.name = 'WiqaBlocked';
    this.finding = finding;
    this.status = 403;
    this.statusCode = 403;
  }
}

class RequestInputs {
  constructor(path = '') {
    this.strings = [];
    this.operatorValues = [];
    this.mode = 'monitor';
    this.path = path;
    this.report = null;
    this.seen = new Set();
    this.blocked = null; // first finding that stopped a call in block mode
    this.cache = new Map();
    this.headerValues = new Set();
    this.ownHost = '';
  }

  derived(key, build) {
    if (!this.cache.has(key)) this.cache.set(key, build(this.strings));
    return this.cache.get(key);
  }

  /** Report a hook finding once per request; throw in block mode. */
  handle(finding) {
    const key = `${finding.kind}|${finding.location}|${finding.detail}`;
    if (!this.seen.has(key)) {
      this.seen.add(key);
      if (this.report) this.report(finding);
    }
    if (this.mode === 'block') {
      if (!this.blocked) this.blocked = finding;
      throw new WiqaBlocked(finding);
    }
  }
}

const current = () => storage.getStore() || null;
const run = (inputs, fn) => storage.run(inputs, fn);

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v) && !Buffer.isBuffer(v);
}

/**
 * facts: { queryPairs: [[k, v]], query?: object, body?: any, path: string, headers: {name: value} }
 * `query` is a framework's parsed query (qs turns password[$ne]=x into {password: {$ne: 'x'}}).
 */
function collect({ queryPairs = [], formPairs = [], query, body, path = '', headers = {} }) {
  const inputs = new RequestInputs(path);
  const strings = new Set();
  const add = (value) => {
    if (typeof value === 'string' && value && strings.size < MAX_STRINGS) strings.add(value.slice(0, MAX_STRING_LEN));
  };
  const addOperator = (value) => {
    if (inputs.operatorValues.length < MAX_OPERATOR_VALUES) inputs.operatorValues.push(value);
  };
  const walk = (node, depth) => {
    if (depth > MAX_DEPTH) return;
    if (Array.isArray(node)) node.forEach((item) => walk(item, depth + 1));
    else if (isPlainObject(node)) {
      if (Object.keys(node).some((k) => k.startsWith('$'))) addOperator(node);
      for (const [key, value] of Object.entries(node)) {
        add(key);
        const op = BRACKET_OPERATOR.exec(key);
        if (op && key.endsWith(']')) addOperator({ [op[1]]: value });
        walk(value, depth + 1);
      }
    } else if (typeof node === 'string') add(node);
    else if (typeof node === 'number' || typeof node === 'bigint') add(String(node));
  };

  for (const [key, value] of [...queryPairs, ...formPairs]) {
    add(key);
    add(value);
    const op = BRACKET_OPERATOR.exec(key);
    if (op && key.endsWith(']')) addOperator({ [op[1]]: value });
  }
  walk(query, 0);
  walk(body, 0);
  for (const segment of path.split('/')) {
    try { add(decodeURIComponent(segment)); } catch { add(segment); }
    add(segment);
  }
  for (const [name, value] of Object.entries(headers)) {
    const v = Array.isArray(value) ? value.join(', ') : String(value ?? '');
    if (TRACKED_HEADERS.includes(name)) {
      add(v);
      inputs.headerValues.add(v.slice(0, MAX_STRING_LEN));
    } else if (name === 'host') {
      inputs.ownHost = v.replace(/:\d+$/, '').replace(/^\[|\]$/g, '').toLowerCase();
    }
  }
  inputs.strings = [...strings];
  return inputs;
}

module.exports = { WiqaBlocked, RequestInputs, current, run, collect, isPlainObject, BRACKET_OPERATOR, storage };
