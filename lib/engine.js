'use strict';
// Bridge to the Rust engine compiled to WebAssembly. Loaded once, synchronously, before any hook is
// installed (so the engine's own file read is never checked by the path guard).
const fs = require('node:fs');
const path = require('node:path');

const OP = { sql: 1, shell: 2, argv: 3, path: 4, userHosts: 5, classify: 6, regex: 7, xss: 8, scan: 9 };
const encoder = new TextEncoder();
const decoder = new TextDecoder();

const wasmFile = path.join(__dirname, '..', 'wasm', 'wiqa_engine.wasm');
const exports_ = new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(wasmFile)), {}).exports;

function call(op, args) {
  const parts = args.map((a) => encoder.encode(String(a)));
  const total = parts.reduce((n, p) => n + 4 + p.length, 0);
  const ptr = exports_.wiqa_alloc(total);
  const view = new DataView(exports_.memory.buffer);
  const bytes = new Uint8Array(exports_.memory.buffer);
  let at = ptr;
  for (const p of parts) {
    view.setUint32(at, p.length, true);
    bytes.set(p, at + 4);
    at += 4 + p.length;
  }
  const packed = exports_.wiqa_call(op, ptr, total);
  exports_.wiqa_free(ptr, total);
  const outPtr = Number(BigInt.asUintN(64, packed) >> 32n);
  const outLen = Number(BigInt.asUintN(64, packed) & 0xffffffffn);
  const out = decoder.decode(new Uint8Array(exports_.memory.buffer, outPtr, outLen).slice());
  exports_.wiqa_free(outPtr, outLen);
  return out;
}

function finding(line) {
  if (!line) return null;
  const [kind, location, detail] = line.split('\t');
  return { kind, location, detail };
}

// Only user values that appear in the text can change it; sending just those keeps calls small.
const present = (text, users) => users.filter((u) => u && text.includes(u));

function checkSql(sql, users, dialect = '') {
  const hits = present(sql, users);
  return hits.length ? finding(call(OP.sql, [sql, dialect, ...hits])) : null;
}

function checkShell(command, users, windows = process.platform === 'win32') {
  const hits = present(command, users);
  return hits.length ? finding(call(OP.shell, [command, windows ? '1' : '0', ...hits])) : null;
}

function checkArgv(argv, users) {
  const hits = users.filter((u) => u && argv.some((a) => a.includes(u)));
  return hits.length ? finding(call(OP.argv, [argv.length, ...argv, ...hits])) : null;
}

function checkPath(target, users) {
  // a percent-encoded value (..%2f..%2f) is compared decoded too, so keep every encoded one
  const hits = users.filter((u) => u && (target.includes(u) || u.includes('%')));
  return hits.length ? finding(call(OP.path, [target, ...hits])) : null;
}

const userHosts = (strings) => {
  const out = call(OP.userHosts, strings);
  return out ? out.split('\n') : [];
};
const classify = (address) => call(OP.classify, [address]) || null;
const regexRisk = (value) => call(OP.regex, [value]) === '1';
const xssRisk = (value) => call(OP.xss, [value]) === '1';

/** Risky values among `values`: Map index -> ['regex' | 'xss', ...]. One engine call for all. */
function scanValues(values) {
  const risky = new Map();
  if (!values.length) return risky;
  const out = call(OP.scan, values);
  for (const line of out ? out.split('\n') : []) {
    const [index, kind] = line.split('\t');
    const i = Number(index);
    risky.set(i, [...(risky.get(i) || []), kind]);
  }
  return risky;
}

module.exports = { checkSql, checkShell, checkArgv, checkPath, userHosts, classify, regexRisk, xssRisk, scanValues };
