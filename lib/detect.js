'use strict';
// Request-level checks, before the app sees the request:
//   nosql-operator: a key that starts with "$" ({"password": {"$ne": ""}} or ?password[$ne]=)
//   regex-dos: a value with a nested quantifier such as (a+)+
//   xss: markup that runs script when rendered
// SQL, commands, files and SSRF are judged later, at the call, where there is no guessing.
const engine = require('./engine');
const { isPlainObject, BRACKET_OPERATOR } = require('./context');

// Generous on purpose: a request is scanned whole, and one too big or too deep to scan is reported as
// oversized-input rather than half-checked (padding must never hide a payload).
const MAX_DEPTH = 256;
// These start with "$" but do nothing in a MongoDB filter: JSON Schema and OpenAPI, and typed values as MongoDB exports them
// ({"$oid": "..."})
const SCHEMA_KEYS = new Set(['$schema', '$ref', '$id', '$anchor', '$defs', '$comment', '$vocabulary', '$dynamicRef', '$dynamicAnchor',
  '$oid', '$date', '$numberLong', '$numberInt', '$numberDouble', '$numberDecimal', '$binary', '$uuid', '$timestamp', '$minKey', '$maxKey', '$symbol']);
// OData (?$top=10): a name in the address, whose value is text. In a JSON body $filter is a MongoDB expression.
const ODATA_KEYS = new Set(['$filter', '$select', '$top', '$skip', '$orderby', '$count', '$expand', '$format', '$search']);
const isOperatorKey = (key) => key.startsWith('$') && !SCHEMA_KEYS.has(key);
const MAX_NODES = 500_000;

/** Turns a list of steps ({finding} or {value, location}) into findings, with one engine call. */
function resolve(steps) {
  if (!steps.length) return [];
  const values = steps.filter((s) => s.value !== undefined);
  const risky = engine.scanValues(values.map((s) => s.value));
  const out = [];
  let index = 0;
  for (const step of steps) {
    if (step.finding) { out.push(step.finding); continue; }
    const value = String(step.value);
    for (const kind of risky.get(index++) || []) {
      // a sentence that mentions a pattern ("my regex (a+)+ is slow") is prose, not a pattern; a $regex
      // or new RegExp built from user text is still judged where it is used
      if (kind === 'regex' && /\s/.test(value)) continue;
      out.push(kind === 'regex'
        ? { kind: 'regex-dos', location: step.location, detail: 'nested-quantifier' }
        : { kind: 'xss', location: step.location, detail: 'script-markup' });
    }
  }
  return out;
}

function querySteps(pairs, prefix, steps = []) {
  for (const [key, value] of pairs) {
    const match = BRACKET_OPERATOR.exec(key);
    if (match) steps.push({ finding: { kind: 'nosql-operator', location: `${prefix}.${key.split('[')[0]}`, detail: match[1] } });
    else if (isOperatorKey(key) && !(prefix === 'query' && ODATA_KEYS.has(key))) steps.push({ finding: { kind: 'nosql-operator', location: `${prefix}.${key}`, detail: key } });
    if (typeof value === 'string' && engine.needsScan(value)) steps.push({ value, location: `${prefix}.${key}` });
  }
  return steps;
}

const scanQuery = (pairs) => resolve(querySteps(pairs, 'query'));
const scanForm = (pairs) => resolve(querySteps(pairs, 'body'));

function jsonSteps(data, prefix = 'body', steps = []) {
  let count = 0;
  let overflow = '';
  const walk = (node, where, depth) => {
    count += 1;
    if (depth > MAX_DEPTH) { overflow = 'too-deep'; return; }
    if (count > MAX_NODES) { overflow = 'too-many-values'; return; }
    if (Array.isArray(node)) Object.entries(node).forEach(([i, item]) => walk(item, `${where}[${i}]`, depth + 1));
    else if (isPlainObject(node)) {
      for (const [key, value] of Object.entries(node)) {
        const bracket = BRACKET_OPERATOR.exec(key);
        if (isOperatorKey(key)) steps.push({ finding: { kind: 'nosql-operator', location: where, detail: key } });
        else if (bracket) steps.push({ finding: { kind: 'nosql-operator', location: `${where}.${key.split('[')[0]}`, detail: bracket[1] } });
        walk(value, `${where}.${key}`, depth + 1);
      }
    } else if (typeof node === 'string' && engine.needsScan(node)) steps.push({ value: node, location: where });
  };
  walk(data, prefix, 0);
  if (overflow) steps.push({ finding: { kind: 'oversized-input', location: prefix, detail: overflow } });
  return steps;
}

const scanJson = (data, prefix = 'body') => resolve(jsonSteps(data, prefix));

/** Keep finding order while judging query, form and JSON text together. */
function scanRequest({ queryPairs = [], formPairs = [], body }, uploads) {
  const steps = querySteps(queryPairs, 'query');
  for (const finding of uploads) steps.push({ finding });
  querySteps(formPairs, 'body', steps);
  if (body !== undefined && body !== null && typeof body === 'object' && !Buffer.isBuffer(body)) jsonSteps(body, 'body', steps);
  return resolve(steps);
}

module.exports = { scanQuery, scanForm, scanJson, scanRequest, regexRisk: engine.regexRisk, xssRisk: engine.xssRisk };
