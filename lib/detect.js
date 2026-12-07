'use strict';
// Request-level checks, before the app sees the request:
//   nosql-operator: a key that starts with "$" ({"password": {"$ne": ""}} or ?password[$ne]=)
//   regex-dos: a value with a nested quantifier such as (a+)+
//   xss: markup that runs script when rendered
// SQL, commands, files and SSRF are judged later, at the call, where there is no guessing.
const engine = require('./engine');
const { isPlainObject, BRACKET_OPERATOR } = require('./context');

const MAX_DEPTH = 32;
const MAX_NODES = 5_000;

/** Turns a list of steps ({finding} or {value, location}) into findings, with one engine call. */
function resolve(steps) {
  const values = steps.filter((s) => s.value !== undefined);
  const risky = engine.scanValues(values.map((s) => s.value));
  const out = [];
  let index = 0;
  for (const step of steps) {
    if (step.finding) { out.push(step.finding); continue; }
    for (const kind of risky.get(index++) || []) {
      out.push(kind === 'regex'
        ? { kind: 'regex-dos', location: step.location, detail: 'nested-quantifier' }
        : { kind: 'xss', location: step.location, detail: 'script-markup' });
    }
  }
  return out;
}

function querySteps(pairs, prefix) {
  const steps = [];
  for (const [key, value] of pairs) {
    const match = BRACKET_OPERATOR.exec(key);
    if (match) steps.push({ finding: { kind: 'nosql-operator', location: `${prefix}.${key.split('[')[0]}`, detail: match[1] } });
    else if (key.startsWith('$')) steps.push({ finding: { kind: 'nosql-operator', location: `${prefix}.${key}`, detail: key } });
    if (typeof value === 'string') steps.push({ value, location: `${prefix}.${key}` });
  }
  return steps;
}

const scanQuery = (pairs) => resolve(querySteps(pairs, 'query'));
const scanForm = (pairs) => resolve(querySteps(pairs, 'body'));

function scanJson(data, prefix = 'body') {
  const steps = [];
  let count = 0;
  const walk = (node, where, depth) => {
    count += 1;
    if (depth > MAX_DEPTH || count > MAX_NODES) return;
    if (Array.isArray(node)) node.forEach((item, i) => walk(item, `${where}[${i}]`, depth + 1));
    else if (isPlainObject(node)) {
      for (const [key, value] of Object.entries(node)) {
        const bracket = BRACKET_OPERATOR.exec(key);
        if (key.startsWith('$')) steps.push({ finding: { kind: 'nosql-operator', location: where, detail: key } });
        else if (bracket) steps.push({ finding: { kind: 'nosql-operator', location: `${where}.${key.split('[')[0]}`, detail: bracket[1] } });
        walk(value, `${where}.${key}`, depth + 1);
      }
    } else if (typeof node === 'string') steps.push({ value: node, location: where });
  };
  walk(data, prefix, 0);
  return resolve(steps);
}

module.exports = { scanQuery, scanForm, scanJson, regexRisk: engine.regexRisk, xssRisk: engine.xssRisk };
