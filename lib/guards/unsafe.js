'use strict';
// Unsafe deserialization, weak password hashing and JWT misuse.
//
// * Unsafe deserialization (an attack, blocked): node-serialize's unserialize, js-yaml's load with a schema
//   that builds JavaScript functions (js-yaml 3 by default), or vm.runIn*Context / new vm.Script, on data
//   the user sent: a request value or a cookie, as is, base64- or hex-decoded. Loading such data runs the
//   attacker's code on the server. The app loading its own config or cache never fires.
// * Weak password hashing (a weakness in the code, logged once, never blocked): a password-like field from
//   the request passed to md5 or sha1 (crypto.createHash / crypto.hash), alone or with a salt around it.
// * JWT misuse (logged once, never blocked), jsonwebtoken: an HMAC secret shorter than 32 bytes or a
//   well-known one ("secret", "changeme"...), or verify() allowing the "none" algorithm.
const crypto = require('node:crypto');
const vm = require('node:vm');
const { syncBuiltinESMExports } = require('node:module');
const { current } = require('../context');
const { explain } = require('../messages');
const { load, patch } = require('./load');

const MIN_SECRET_BYTES = 32;
const MIN_PASSWORD_LEN = 4;
// a salt is at most this much longer than the password; longer data (a response body for an ETag) is not a hash input
const MAX_SALT_BYTES = 128;
const WELL_KNOWN_SECRETS = new Set(['secret', 'secret_key', 'secretkey', 'changeme', 'change-me', 'password',
  'jwt_secret', 'jwt-secret', 'your-secret-key', 'your_secret_key', 'mysecret', 'supersecret', 'super-secret',
  'secret123', '123456', 'development', 'dev', 'test', 'key', 'default', 'shhhhh', 'keyboard cat']);
// md5 and sha1 only: sha256 is also a correct pre-hash before bcrypt, so flagging it would warn about good code
const FAST_HASHES = ['md5', 'sha1'];

let outsideLogger = console;
const noticedOutside = new Set();
let busy = false;

const setLogger = (logger) => { outsideLogger = logger || console; };

/** A weakness: through the request's engine when there is one, else straight to the logger, once. */
function note(finding) {
  const inputs = current();
  if (inputs && inputs.notice) { inputs.note(finding); return; }
  const key = `${finding.kind}|${finding.detail}`;
  if (noticedOutside.has(key)) return;
  noticedOutside.add(key);
  const text = explain(finding);
  outsideLogger.warn(`wiqa ${finding.kind} ${finding.location} op=${finding.detail} | ${text.ar} | الحل: ${text.fix_ar}`);
}

// ---------- deserialization ----------

function decodings(value) {
  const out = [Buffer.from(value, 'utf8')];
  const compact = value.trim();
  if (compact.length >= 8) {
    if (/^[A-Za-z0-9+/_-]+={0,2}$/.test(compact)) out.push(Buffer.from(compact, 'base64'));
    if (/^(?:[0-9a-fA-F]{2})+$/.test(compact)) out.push(Buffer.from(compact, 'hex'));
  }
  return out;
}

const userPayloads = (inputs) => inputs.derived('payloads', (strings) => {
  const set = new Set();
  for (const value of [...strings, ...inputs.cookies]) {
    for (const d of decodings(value)) if (d.length >= 2) set.add(d.toString('latin1'));
  }
  return set;
});

const asBuffer = (data) => (typeof data === 'string' ? Buffer.from(data, 'utf8')
  : Buffer.isBuffer(data) || data instanceof Uint8Array ? Buffer.from(data) : null);

function checkDeserialize(data, inputs, kind) {
  const blob = asBuffer(data);
  if (!blob) return [];
  return userPayloads(inputs).has(blob.toString('latin1'))
    ? [{ kind: 'unsafe-deserialization', location: kind, detail: 'user-data' }] : [];
}

function guardDeserialize(data, kind) {
  const inputs = current();
  if (!inputs || busy) return;
  busy = true;
  let findings;
  try { findings = checkDeserialize(data, inputs, kind); } finally { busy = false; }
  for (const finding of findings) inputs.handle(finding);
}

const deserializer = (kind, when = () => true) => (original) => function guarded(...args) {
  if (when(args)) guardDeserialize(args[0], kind);
  return original.apply(this, args);
};

const MIN_CODE_TAINT = 8;

/**
 * vm runs code, so user text anywhere inside it is the attack: vm.runInNewContext(`(${req.query.expr})`)
 * wraps the payload in the app's own characters. Short values (an id, "yes") are not enough to count.
 */
function guardCode(code, kind) {
  const inputs = current();
  if (!inputs || busy || typeof code !== 'string') return;
  busy = true;
  let hit = false;
  try {
    for (const payload of userPayloads(inputs)) {
      const text = Buffer.from(payload, 'latin1').toString('utf8');
      if (code === text || (text.length >= MIN_CODE_TAINT && code.includes(text))) { hit = true; break; }
    }
  } finally { busy = false; }
  if (hit) inputs.handle({ kind: 'unsafe-deserialization', location: kind, detail: 'user-data' });
}

const codeRunner = (kind) => (original) => function guarded(...args) {
  guardCode(args[0], kind);
  return original.apply(this, args);
};

function jsTypesIn(schema) {
  const types = [...(schema?.explicit || []), ...(schema?.compiledExplicit || []), ...(schema?.implicit || [])];
  return types.some((t) => /^tag:yaml\.org,2002:js\//.test(t?.tag || ''));
}

/** js-yaml: unsafe when the schema in use can build JavaScript values (functions, regexps). */
function patchYaml(yaml) {
  if (!yaml) return [];
  const unsafe = (options) => jsTypesIn(options?.schema ?? yaml.DEFAULT_FULL_SCHEMA);
  const done = [];
  if (patch(yaml, 'load', deserializer('js-yaml', (args) => unsafe(args[1])))) done.push('js-yaml.load');
  if (patch(yaml, 'loadAll', deserializer('js-yaml', (args) => unsafe(typeof args[1] === 'function' ? args[2] : args[1])))) {
    done.push('js-yaml.loadAll');
  }
  return done;
}

function patchNodeSerialize(module) {
  return module && patch(module, 'unserialize', deserializer('node-serialize')) ? ['node-serialize.unserialize'] : [];
}

function patchVm() {
  const done = [];
  for (const name of ['runInNewContext', 'runInThisContext', 'runInContext', 'compileFunction']) {
    if (patch(vm, name, codeRunner(`vm.${name}`))) done.push(`vm.${name}`);
  }
  const OriginalScript = vm.Script;
  if (!OriginalScript[Symbol.for('wiqa.patched')]) {
    class Script extends OriginalScript {
      constructor(code, ...rest) {
        guardCode(code, 'vm.Script');
        super(code, ...rest);
      }
    }
    Object.defineProperty(Script, Symbol.for('wiqa.patched'), { value: OriginalScript });
    Object.defineProperty(Script, 'name', { value: 'Script' });
    vm.Script = Script;
    done.push('vm.Script');
  }
  return done;
}

// ---------- password hashing ----------

function checkHash(data, inputs, algorithm) {
  if (!inputs.secrets.length) return [];
  const blob = asBuffer(data);
  if (!blob) return [];
  for (const secret of inputs.secrets) {
    const password = Buffer.from(secret, 'utf8');
    if (password.length >= MIN_PASSWORD_LEN && blob.length <= password.length + MAX_SALT_BYTES && (blob.equals(password) || blob.subarray(0, password.length).equals(password)
      || (blob.length >= password.length && blob.subarray(blob.length - password.length).equals(password)))) {
      return [{ kind: 'weak-password-hash', location: `crypto.${algorithm}`, detail: algorithm }];
    }
  }
  return [];
}

function guardHash(data, algorithm) {
  const inputs = current();
  if (!inputs || busy || !inputs.secrets.length) return;
  for (const finding of checkHash(data, inputs, algorithm)) note(finding);
}

const fastName = (name) => {
  const plain = String(name).toLowerCase().replace('-', '');
  return FAST_HASHES.includes(plain) ? plain : null;
};

function patchCrypto() {
  const done = [];
  if (patch(crypto, 'createHash', (original) => function createHash(algorithm, ...rest) {
    const hash = original.call(this, algorithm, ...rest);
    const fast = fastName(algorithm);
    if (fast) {
      const update = hash.update;
      hash.update = function guardedUpdate(data, ...more) {
        guardHash(data, fast);
        return update.call(this, data, ...more);
      };
    }
    return hash;
  })) done.push('crypto.createHash');
  if (patch(crypto, 'hash', (original) => function hash(algorithm, data, ...rest) {
    const fast = fastName(algorithm);
    if (fast) guardHash(data, fast);
    return original.call(this, algorithm, data, ...rest);
  })) done.push('crypto.hash');
  return done;
}

// ---------- JWT ----------

function checkJwtKey(key, algorithm) {
  const alg = String(algorithm || 'HS256');
  if (!alg.toUpperCase().startsWith('HS')) return [];
  const raw = typeof key === 'string' ? Buffer.from(key, 'utf8') : Buffer.isBuffer(key) ? key : null;
  if (!raw) return [];
  if (WELL_KNOWN_SECRETS.has(raw.toString('utf8').trim().toLowerCase())) return [{ kind: 'jwt-misuse', location: 'jwt', detail: 'well-known-secret' }];
  if (raw.length < MIN_SECRET_BYTES) return [{ kind: 'jwt-misuse', location: 'jwt', detail: 'short-secret' }];
  return [];
}

function checkJwtVerify(key, options) {
  const algorithms = options?.algorithms;
  const names = typeof algorithms === 'string' ? [algorithms] : Array.isArray(algorithms) ? algorithms : [];
  if (names.some((a) => String(a).toLowerCase() === 'none')) return [{ kind: 'jwt-misuse', location: 'jwt', detail: 'alg-none-allowed' }];
  const hmac = names.find((a) => String(a).toUpperCase().startsWith('HS'));
  return hmac || !names.length ? checkJwtKey(key, hmac || 'HS256') : [];
}

function patchJsonwebtoken(jwt) {
  if (!jwt) return [];
  const done = [];
  if (patch(jwt, 'sign', (original) => function sign(payload, key, options, ...rest) {
    const algorithm = options && typeof options === 'object' ? options.algorithm : undefined;
    for (const finding of checkJwtKey(key, algorithm)) note(finding);
    return original.call(this, payload, key, options, ...rest);
  })) done.push('jsonwebtoken.sign');
  if (patch(jwt, 'verify', (original) => function verify(token, key, options, ...rest) {
    const opts = options && typeof options === 'object' ? options : undefined;
    if (typeof key === 'string' || Buffer.isBuffer(key)) for (const finding of checkJwtVerify(key, opts)) note(finding);
    return original.call(this, token, key, options, ...rest);
  })) done.push('jsonwebtoken.verify');
  return done;
}

/**
 * jose is an ES module: its exports cannot be replaced. Its HMAC keys all go through WebCrypto's importKey,
 * and its classes can be changed in place, so those are watched. A weak key is reported only when jose
 * itself is the caller: the app may use short HMAC keys for things that are not tokens.
 */
const JOSE_FRAME = /[\\/]node_modules[\\/](?:[^\n]*[\\/])?jose[\\/]/;

function patchJose() {
  const done = [];
  const subtle = globalThis.crypto?.subtle && Object.getPrototypeOf(globalThis.crypto.subtle);
  if (!subtle) return done;
  if (patch(subtle, 'importKey', (original) => function importKey(format, key, algorithm, ...rest) {
    if (format === 'raw' && algorithm?.name === 'HMAC' && ArrayBuffer.isView(key)) {
      const findings = checkJwtKey(Buffer.from(key.buffer, key.byteOffset, key.byteLength), 'HS256');
      if (findings.length && JOSE_FRAME.test(new Error('caller').stack)) findings.forEach(note);
    }
    return original.call(this, format, key, algorithm, ...rest);
  })) done.push('jose');
  let jose = null;
  try { jose = load('jose'); } catch { /* Node without require(esm): the key check still works */ }
  if (jose?.UnsecuredJWT) {
    patch(jose.UnsecuredJWT, 'decode', (original) => function decode(...args) {
      note({ kind: 'jwt-misuse', location: 'jwt', detail: 'alg-none-allowed' });
      return original.apply(this, args);
    });
  }
  return done;
}

function install() {
  const done = [...patchVm(), ...patchCrypto(), ...patchYaml(load('js-yaml')), ...patchNodeSerialize(load('node-serialize')),
    ...patchJsonwebtoken(load('jsonwebtoken')), ...patchJose()];
  syncBuiltinESMExports();
  return done;
}

module.exports = {
  install, setLogger, checkDeserialize, checkHash, checkJwtKey, checkJwtVerify, patchYaml, patchNodeSerialize,
  patchJsonwebtoken,
};
