'use strict';
// Per-request record of what the user sent, so the hooks on databases, commands, files and outbound
// connections can tell user input from the app's own values. Outside a request there is no record and
// every hook does nothing.
const engine = require('./engine');
const { AsyncLocalStorage } = require('node:async_hooks');
const { values: occupied, json } = require('./arrays');
const { spares, UNREAD } = require('./allow');

// Every value the user sent is kept whole: a cap that dropped values or cut them short would let an attacker
// pad the request and slip the real payload past the checks. Only absurd requests go over these, and they are
// flagged as oversized-input instead of being half-inspected.
const MAX_TOTAL_CHARS = 8_000_000;
const MAX_OPERATOR_VALUES = 5_000;
const MAX_DEPTH = 256;
const BASE64 = /^[A-Za-z0-9+/_-]+={0,2}$/;
const PRINTABLE_FAIL = /[\u0000-\u0008\u000e-\u001f�]/; // control bytes or broken UTF-8: not text
const TRACKED_HEADERS = ['user-agent', 'referer'];
const CUSTOM_HEADER = /^x-/;
const PROXY_HEADER = /^x-(forwarded|real-ip|request-id|amzn|cloud|vercel|nf-)/;
// password-like field names: their values are compared in memory (weak hashing), never logged
const SECRET_KEY = /(^|[_\-.])(pass(word|phrase)?|passwd|pwd|otp|pin|passcode)$|^(pass(word|phrase)?|passwd|pwd|otp|pin)$|[a-z]Pass(word|phrase)$/i;
// id-like field names; case matters for camelCase (orderId), so "paid", "valid" or "android" are not ids
const ID_KEY = /(^|[_\-.])(?:[iI][dD][sS]?|[pP][kK]|[uU][uU][iI][dD]|[uU][iI][dD])$|[a-z](Id|Ids|ID|IDs|Uuid|UUID)$/;
const BRACKET_OPERATOR = /\[\s*(\$[A-Za-z]+)\s*\]/;

const allowsNothing = () => false;
// one per process, not per copy: with two copies of wiqa (a nested node_modules), the hooks of the first to load
// must still see the requests the other's middleware starts
const STORAGE = Symbol.for('wiqa.storage');
const storage = globalThis[STORAGE] ??= new AsyncLocalStorage();

class WiqaBlocked extends Error {
  constructor(finding) {
    super(`blocked by wiqa: ${finding.kind} at ${finding.location}`);
    this.name = 'WiqaBlocked';
    this.finding = finding;
    this.status = 403;
    this.statusCode = 403;
  }
}

const LAST_RESORT = new Set(['uncaughtException', 'uncaughtExceptionMonitor', 'unhandledRejection']);
let surviving = false;

/**
 * A refusal is thrown from the dangerous call. Where nothing can catch it (an event callback, an async Express 4
 * handler) Node would end the process, so one bad request could stop the server. From the first refusal on, a
 * refusal that gets that far answers its own request instead. Every other error goes on exactly as before.
 */
function survive() {
  if (surviving) return;
  surviving = true;
  const { emit } = process;
  process.emit = function emitUnlessRefused(event, error, ...rest) {
    if (!LAST_RESORT.has(event) || !(error instanceof WiqaBlocked) || !error.answer) return emit.call(this, event, error, ...rest);
    error.answer();
    return true;
  };
}

class RequestInputs {
  constructor(path = '') {
    this._strings = [];
    this._operatorValues = [];
    this._roots = []; // the parsed query and body themselves, for checks that compare whole objects
    this.mode = 'monitor';
    this.path = path;
    this.report = null;
    this._seen = null;
    this.blocked = null; // first finding that stopped a call in block mode
    this._cache = null;
    this._headerValues = new Set();
    this._unread = undefined; // see unreadEssence
    this._facts = null; // what the request sent, not read yet (see lazily)
    // IDOR: values the user named records with (path segments, id-like fields), and who the user is
    this._idValues = new Set();
    this.userSet = false;
    this.admin = false;
    this._owners = null;
    this._secrets = []; // password-like field values
    this._cookies = []; // cookie values
    this.notice = null; // weaknesses in the app's code: logged once, never blocked, not an attack
    this.overflow = ''; // why the request could not be inspected whole ('' when it could)
    // A body the framework parses after wiqa ran (wiqa mounted before express.json(), multer filling
    // req.body): read where the dangerous call happens, so middleware order cannot hide it.
    this.lateBody = null;
    this.onLateBody = null; // told once when a late body shows up (wiqa was mounted before the parser)
    this.absorbed = new WeakSet();
    this._internalHosts = null; // 'host:port' the owner lets users name
    this.unread = false; // part of the request could not be read, so nobody knows what else the user sent
    this.eased = null; // names of the checks that only log on this path (paths)
    this.allows = allowsNothing; // findings the owner declared as wanted (htmlFields)
    this._stored = null; // risky texts read back from the database (stored.js), and those nobody has looked at yet
    this.waiting = null;
    this.answer = null; // sends the 403 when the refusal was thrown where the framework cannot see it
  }

  get stored() { if (this.waiting) this.waiting.take(this); return this._stored; }
  set stored(value) { this._stored = value; }
  get seen() { return this._seen || (this._seen = new Set()); }
  set seen(value) { this._seen = value; }
  get cache() { return this._cache || (this._cache = new Map()); }
  set cache(value) { this._cache = value; }
  get owners() { return this._owners || (this._owners = new Set()); }
  set owners(value) { this._owners = value; }
  get internalHosts() { return this._internalHosts || (this._internalHosts = new Set()); }
  set internalHosts(value) { this._internalHosts = value; }

  get strings() { this.refresh(); return this._strings; }
  set strings(value) { this._strings = value; this.cache.clear(); }
  get operatorValues() { this.refresh(); return this._operatorValues; }
  set operatorValues(value) { this._operatorValues = value; }
  get roots() { this.refresh(); return this._roots; }
  get headerValues() { this.read(); return this._headerValues; }
  set headerValues(value) { this._headerValues = value; }
  get cookies() { this.read(); return this._cookies; }
  set cookies(value) { this._cookies = value; }
  get idValues() { this.refresh(); return this._idValues; }
  set idValues(value) { this._idValues = value; }
  get secrets() {
    // asked at every hash, and Express hashes each answer (ETag): the rest of the request is not read for that
    if (this._facts && !holdsSecret(this._facts)) this.readLate(); else this.refresh();
    return this._secrets;
  }
  set secrets(value) { this._secrets = value; }

  /** Reads what the request sent, the first time a check asks for it. */
  read() {
    const facts = this._facts;
    if (!facts) return;
    this._facts = null; // what fill() asks for on its way is not read again
    try { fill(this, facts); } catch (error) { this._facts = facts; throw error; } // unread, never empty
    if (this.overflow) this.handle({ kind: 'oversized-input', location: 'request', detail: this.overflow });
  }

  /** Takes in a body that appeared after the request was first read. */
  refresh() { this.read(); this.readLate(); }

  readLate() {
    if (!this.lateBody) return;
    let body;
    try { body = this.lateBody(); } catch { return; }
    if (body === undefined || body === null || body === '') return;
    const key = typeof body === 'object' ? body : null;
    if (key ? this.absorbed.has(key) : this.absorbedText === body) return;
    if (key) {
      this.absorbed.add(key);
      // a getter that makes a new object at every read holds nothing new
      if (isPlainObject(body)) {
        let text;
        try { text = json(body); } catch { /* cannot be written as text (a cycle): read again */ }
        if (text !== undefined && text === this.absorbedJson) return;
        this.absorbedJson = text;
      }
    } else this.absorbedText = body;
    if (this.onLateBody) this.onLateBody();
    this.merge(collect({ body: Buffer.isBuffer(body) ? body.toString('utf8') : body }));
  }

  /** Findings about a part of the request that was read late. */
  handleAll(findings) { for (const finding of findings) if (!this.allows(finding)) this.handle(finding); }

  /** What another part of the same request held. */
  merge(late) {
    this.read();
    if (!this.knownStrings || this.knownLength !== this._strings.length) this.knownStrings = new Set(this._strings);
    for (const value of late._strings) this._headerValues.delete(value);
    for (const value of late._strings) if (!this.knownStrings.has(value)) {
      this.knownStrings.add(value);
      this._strings.push(value);
    }
    this.knownLength = this._strings.length;
    this._operatorValues.push(...late._operatorValues);
    this._roots.push(...late._roots);
    for (const id of late._idValues) this._idValues.add(id);
    this._secrets.push(...late._secrets);
    this.cache.clear();
    if (late.overflow && !this.overflow) {
      this.overflow = late.overflow;
      this.handle({ kind: 'oversized-input', location: 'body', detail: late.overflow });
    }
  }

  /** Marks the body wiqa already read at the door, so it is not taken in twice. */
  seenBody(body) {
    if (body && typeof body === 'object') this.absorbed.add(body);
    else if (typeof body === 'string') this.absorbedText = body;
  }

  note(finding) {
    if (this.notice) this.notice(finding);
  }

  derived(key, build) {
    this.refresh();
    if (!this.cache.has(key)) this.cache.set(key, build(this._strings));
    return this.cache.get(key);
  }

  /** What an app may make of what the user sent, for a statement ('sql') or a command ('shell') of `size` characters. */
  forms(kind, size) {
    const most = 2 ** Math.ceil(Math.log2(Math.max(size * 3, 4096))); // bytes; some room, so that few statements ask anew
    return this.derived(`${kind} ${most} ${this.strings.length}`, (strings) => engine.forms(strings, kind, most));
  }

  /**
   * The same of texts that nobody read yet, or null: the other spellings that fill() gives them have the same essence
   * (plainTexts() lets through no text that holds another).
   */
  unreadEssence() {
    if (!this._facts) return null;
    if (this._unread === undefined) {
      const texts = plainTexts(this._facts);
      const agent = this._facts.headers['user-agent'];
      this._unread = texts && (typeof agent === 'string'
        ? engine.essenceKept([agent]) + engine.essence(texts.filter((text) => text !== agent)) : engine.essence(texts));
    }
    return this._unread;
  }

  /** The user's texts as engine.mayBeRewritten looks at them. */
  essence() { return this.derived(`essence ${this.strings.length}`, engine.essence); }

  /**
   * The first finding of these checks that this path is not spared: one that only logs here must not hide the next.
   * {finding, clean}: clean when no check found anything.
   */
  firstOf(...checks) {
    let clean = true;
    for (const check of checks) {
      const finding = check();
      if (!finding) continue;
      if (!spares(this.eased, finding)) return { finding, clean: false };
      clean = false;
      this.handle(finding);
    }
    return { finding: null, clean };
  }

  /** Report a hook finding once per request; throw in block mode. */
  handle(finding) {
    if (UNREAD.has(finding.detail) || finding.kind === 'oversized-input') this.unread = true;
    if (spares(this.eased, finding)) { if (this.warn) this.warn(finding); return; }
    const key = `${finding.kind}|${finding.location}|${finding.detail}`;
    if (!this.seen.has(key)) {
      this.seen.add(key);
      if (this.report) this.report(finding);
    }
    if (this.mode === 'block') {
      if (!this.blocked) this.blocked = finding;
      const refusal = new WiqaBlocked(finding);
      if (this.answer) {
        Object.defineProperty(refusal, 'answer', { value: this.answer }); // not enumerable: never logged
        survive();
      }
      throw refusal;
    }
  }
}

const current = () => storage.getStore() || null;

const told = new Set();
/** A mistake of wiqa's own, said once per place. */
function fault(place, error) {
  if (told.has(place)) return;
  told.add(place);
  const at = String(error?.stack || '').split('\n').find((line) => line.includes('wiqa')) || '';
  process.emitWarning(`wiqa: an internal error in ${place}, please report it. In monitor mode the app goes on, unchecked at this `
    + `place: ${error?.name || 'Error'}: ${error?.message}${at && ` ${at.trim()}`}`, { code: 'WIQA_FAULT' });
}

/**
 * fn, made harmless: in monitor mode an error of wiqa's own ends as a warning and no answer, never as an error in
 * the app. In block mode it is thrown, because an attack that breaks a check must not get through.
 */
function recover(place, error, self, args) {
  const mode = current()?.mode ?? args[0]?.mode ?? self?.mode;
  if (mode !== 'monitor' || error instanceof WiqaBlocked) throw error;
  fault(place, error);
  return undefined;
}
const harmless = (place, fn) => function checked(...args) {
  try {
    const answer = fn.apply(this, args);
    return answer instanceof Promise ? answer.catch((error) => recover(place, error, this, args)) : answer;
  } catch (error) { return recover(place, error, this, args); }
};
const run = (inputs, fn) => storage.run(inputs, fn);

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v) && !Buffer.isBuffer(v);
}

/**
 * facts: { queryPairs: [[k, v]], query?: object, body?: any, path: string, headers: {name: value} }
 * `query` is a framework's parsed query (qs turns password[$ne]=x into {password: {$ne: 'x'}}).
 */
const collect = (facts) => fill(new RequestInputs(facts.path), facts);

const MAX_UNREAD = 4_096; // characters: a longer request is read at the door, where one too big to inspect is refused
const MAX_UNREAD_VALUE = 240; // a value this short cannot nest deeper than MAX_DEPTH, however it is encoded
const mayBeDeep = (value) => {
  if (value.length <= MAX_UNREAD_VALUE) return false;
  const trimmed = value.trim(); // what fill() opens: JSON, or base64 with JSON in it
  return trimmed[0] === '{' || trimmed[0] === '[' || BASE64.test(trimmed);
};
const flat = (query) => { for (const key in query) if (typeof query[key] !== 'string') return false; return true; };

/**
 * collect(), put off until a check needs the values: most requests never reach a dangerous call with anything a user
 * sent. Only for a short request, and from copies: what the app writes into req.query, req.body or req.headers later is
 * not something the user sent, and what it takes out of them was sent all the same.
 */
function lazily(facts) {
  const { queryPairs = [], formPairs = [], query, body, path = '', headers = {} } = facts;
  if (formPairs.length || !flat(query)) return collect(facts);
  const copy = { size: path.length, nodes: 0 };
  const copied = copyOf(body, copy, 0);
  if (copied === LARGE) return collect(facts);
  let { size } = copy;
  let deep = path.length > MAX_UNREAD_VALUE;
  for (const [key, value] of queryPairs) {
    size += key.length + value.length;
    deep = deep || mayBeDeep(key) || mayBeDeep(value);
  }
  const kept = {}; // only the headers fill() looks at
  for (const name in headers) if (name === 'cookie' || name[0] === 'x' || TRACKED_HEADERS.includes(name)) {
    kept[name] = Array.isArray(headers[name]) ? [...headers[name]] : headers[name];
    const text = String(headers[name] ?? '');
    size += text.length;
    if (text.length > MAX_UNREAD_VALUE) deep = deep || (name === 'cookie' ? cookieValues(text).some(mayBeDeep) : mayBeDeep(text));
  }
  if (deep || size > MAX_UNREAD) return collect(facts);
  const inputs = new RequestInputs(path);
  inputs._facts = { queryPairs, query: { ...query }, body: copied, path, headers: kept, roots: [query, body] };
  return inputs;
}

const holdsSecret = ({ queryPairs, body }) => queryPairs.some(([key]) => SECRET_KEY.test(key))
  || (isPlainObject(body) && Object.keys(body).some((key) => SECRET_KEY.test(key)));
const LARGE = Symbol('large');
const MAX_COPIED = 200; // values of a body
const MAX_COPIED_DEPTH = 8;

/** A short body of plain values, copied, or LARGE for one that has to be read at once: also one with an operator in it. */
function copyOf(node, copy, depth) {
  copy.nodes += 1;
  if (copy.nodes > MAX_COPIED || depth > MAX_COPIED_DEPTH) return LARGE;
  if (typeof node === 'string') {
    copy.size += node.length;
    return copy.size > MAX_UNREAD || mayBeDeep(node) ? LARGE : node;
  }
  if (node === null || node === undefined || typeof node === 'number' || typeof node === 'boolean') return node;
  if (typeof node !== 'object') return LARGE;
  const list = Array.isArray(node);
  if (list ? node.length > MAX_COPIED : Object.getPrototypeOf(node) !== Object.prototype && Object.getPrototypeOf(node) !== null) return LARGE;
  const made = list ? [] : Object.create(null); // where "__proto__" is a name like any other
  for (const key of Object.keys(node)) {
    if (!list) {
      copy.size += key.length;
      if (copy.size > MAX_UNREAD || key.includes('$') || mayBeDeep(key)) return LARGE;
    }
    const one = copyOf(node[key], copy, depth + 1);
    if (one === LARGE) return LARGE;
    if (list) made.push(one); else made[key] = one;
  }
  return made;
}

/** The texts of facts that nobody read yet, as they were sent, or null when one of them may hold another. */
function plainTexts({ queryPairs, query, body, path, headers }) {
  const texts = path.split('/');
  for (const [key, value] of queryPairs) texts.push(key, value);
  const walk = (node) => {
    if (typeof node === 'string') texts.push(node);
    else if (typeof node === 'number') texts.push(String(node));
    else if (node && typeof node === 'object') for (const key of Object.keys(node)) { if (!Array.isArray(node)) texts.push(key); walk(node[key]); }
  };
  walk(query);
  walk(body);
  for (const name in headers) {
    const text = Array.isArray(headers[name]) ? headers[name].join(', ') : String(headers[name] ?? '');
    if (name === 'cookie') texts.push(...cookieValues(text)); else texts.push(text);
  }
  const line = texts.join('\0');
  if (line.includes('%')) return null;
  // trim() takes a byte order mark off and the engine does not; and it reads a long text otherwise than a short one, which
  // such a text may become when it is trimmed or put in lower case.
  if (line.includes('\ufeff') || (line.length > MAX_PLAIN_TEXT && texts.some((text) => text.length > MAX_PLAIN_TEXT))) return null;
  if ((line.includes('{') || line.includes('[')) && texts.some((text) => /^\s*[{[]/.test(text))) return null;
  if (MAY_BE_BASE64.test(line) && texts.some(isBase64)) return null;
  return texts;
}
const MAX_PLAIN_TEXT = 1000; // UTF-16 units: at most 3000 bytes, and the engine's limit for a short text is 4096
const MAY_BE_BASE64 = /(?:^|\0)\s*[A-Za-z0-9+/_-]{6,}={0,2}\s*(?:\0|$)/;
const isBase64 = (text) => {
  const trimmed = text.trim();
  if (trimmed.length < 8 || !BASE64.test(trimmed)) return false;
  const decoded = Buffer.from(trimmed, 'base64').toString('utf8');
  return decoded !== '' && !PRINTABLE_FAIL.test(decoded);
};

function fill(inputs, { queryPairs = [], formPairs = [], query, body, path = '', headers = {}, roots = [query, body] }) {
  const strings = new Set();
  let total = 0;
  const keep = (value) => {
    if (!value || strings.has(value)) return;
    total += value.length;
    if (total > MAX_TOTAL_CHARS) { inputs.overflow = 'too-much-text'; return; }
    strings.add(value);
  };
  const add = (value, depth = 0) => {
    if (typeof value !== 'string' || !value) return;
    keep(value);
    // apps often tidy a value before use: " x' OR 1=1-- ".trim(), or email.toLowerCase()
    const trimmed = value.trim();
    if (trimmed !== value) keep(trimmed);
    const lower = value.toLowerCase();
    if (lower !== value) keep(lower);
    // a base64 value (a pagination cursor, a token) is read decoded as well
    if (trimmed.length >= 8 && BASE64.test(trimmed)) {
      const decoded = Buffer.from(trimmed, 'base64').toString('utf8');
      if (decoded && !PRINTABLE_FAIL.test(decoded)) add(decoded, depth + 1);
    }
    // JSON sent inside a value (?filter={"name":...}, a text/plain body the app JSON.parses) is read too
    const first = trimmed[0];
    if ((first === '{' || first === '[') && depth < 4) {
      let parsed;
      try { parsed = JSON.parse(trimmed); } catch { return; }
      walk(parsed, depth + 1);
    }
  };
  const addOperator = (value) => {
    if (inputs._operatorValues.length < MAX_OPERATOR_VALUES) inputs._operatorValues.push(value);
    else inputs.overflow = 'too-many-operators';
  };
  const walk = (node, depth) => {
    if (depth > MAX_DEPTH) { inputs.overflow = 'too-deep'; return; }
    // Object.values: a field named a[4294967294] makes an array of 4 billion empty places, never visited one by one
    if (Array.isArray(node)) Object.values(node).forEach((item) => walk(item, depth + 1));
    else if (isPlainObject(node)) {
      if (Object.keys(node).some((k) => k.startsWith('$'))) addOperator(node);
      for (const [key, value] of Object.entries(node)) {
        add(key);
        const op = BRACKET_OPERATOR.exec(key);
        if (op && key.endsWith(']')) addOperator({ [op[1]]: value });
        walk(value, depth + 1);
      }
    } else if (typeof node === 'string') add(node, depth);
    else if (typeof node === 'number' || typeof node === 'bigint') add(String(node));
  };

  const addId = (value) => {
    if (value === '' || value === null || value === undefined) return;
    const text = String(value);
    for (const id of idSpellings(text)) inputs._idValues.add(id);
    // ?ids=1,2,3 names three records
    if (text.includes(',')) for (const one of text.split(',')) if (one) for (const id of idSpellings(one)) inputs._idValues.add(id);
  };
  const collectIds = (node, underIdKey, depth) => {
    if (depth > MAX_DEPTH) return;
    if (Array.isArray(node)) Object.values(node).forEach((item) => collectIds(item, underIdKey, depth + 1));
    else if (isPlainObject(node)) {
      for (const [key, value] of Object.entries(node)) collectIds(value, isIdKey(key), depth + 1);
    } else if (underIdKey && (typeof node === 'string' || typeof node === 'number' || typeof node === 'bigint')) addId(node);
  };
  for (const [key, value] of [...queryPairs, ...formPairs]) {
    add(key);
    add(value);
    if (isIdKey(key)) addId(value);
    if (value && SECRET_KEY.test(key)) inputs._secrets.push(String(value));
    const op = BRACKET_OPERATOR.exec(key);
    if (op && key.endsWith(']')) addOperator({ [op[1]]: value });
  }
  walk(query, 0);
  walk(body, 0);
  inputs._roots = roots.filter((root) => root && typeof root === 'object');
  collectIds(query, false, 0);
  collectIds(body, false, 0);
  if (isPlainObject(body)) {
    for (const [key, value] of Object.entries(body)) {
      if (typeof value === 'string' && value && SECRET_KEY.test(key)) inputs._secrets.push(value);
    }
  }
  for (const segment of path.split('/')) {
    let decoded = segment;
    try { decoded = decodeURIComponent(segment); } catch { /* keep as sent */ }
    add(decoded);
    add(segment);
    addId(decoded);
  }
  // A value that the address or the body names too is one the user chose, wherever else it stands.
  const addHeader = (text) => {
    for (const form of [text, text.trim(), text.toLowerCase()]) if (!strings.has(form)) inputs._headerValues.add(form);
    add(text);
  };
  for (const [name, value] of Object.entries(headers)) {
    const v = Array.isArray(value) ? occupied(value).join(', ') : String(value ?? '');
    if (TRACKED_HEADERS.includes(name)) {
      addHeader(v);
    } else if (name === 'cookie') {
      for (const value of cookieValues(v)) {
        inputs._cookies.push(value);
        addHeader(value);
      }
    } else if (CUSTOM_HEADER.test(name) && !PROXY_HEADER.test(name)) {
      // X-Tenant, X-Api-Version...: apps read them and sometimes build queries from them
      addHeader(v);
    }
  }
  inputs._strings = [...strings];
  return inputs;
}

const HEX_ID = /^\{?[0-9a-f]{8}-?(?:[0-9a-f]{4}-?){3}[0-9a-f]{12}\}?$|^[0-9a-f]{24}$/i;

/** The same record written another way: "02001", " 2001" and "2001abc" (parseInt), 65F0... (ObjectId, UUID). */
function idSpellings(sent) {
  const text = sent.trim();
  const spellings = new Set([sent, text]);
  const number = Number(text);
  const parsed = parseInt(text, 10);
  if (text && Number.isSafeInteger(number)) spellings.add(String(number));
  if (Number.isSafeInteger(parsed)) spellings.add(String(parsed));
  if (HEX_ID.test(text)) {
    const lower = text.toLowerCase().replace(/[{}]/g, '');
    spellings.add(lower);
    const hex = lower.replaceAll('-', '');
    if (hex.length === 32) spellings.add(hex.replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5'));
  }
  return spellings;
}

function isIdKey(key) {
  const text = String(key);
  const bracket = text.indexOf('[');
  const root = bracket === -1 ? text : text.slice(0, bracket);
  return ID_KEY.test(root) || /^(id|ids|pk|uuid|uid)$/i.test(root);
}

function cookieValues(header) {
  const values = [];
  // every cookie counts (no cap: fifty dummy cookies must not hide the real one); frameworks differ on
  // %-decoding cookie values, so both the raw and the decoded value are tracked
  for (const part of header.split(';')) {
    const at = part.indexOf('=');
    if (at === -1) continue;
    const raw = part.slice(at + 1).trim().replace(/^"|"$/g, '');
    let decoded = raw;
    try { decoded = decodeURIComponent(raw); } catch { /* keep as sent */ }
    for (const value of new Set([raw, decoded])) if (value) values.push(value);
  }
  return values;
}

module.exports = { SECRET_KEY, ID_KEY, isIdKey, WiqaBlocked, RequestInputs, current, run, collect, lazily, isPlainObject, BRACKET_OPERATOR, storage, harmless, fault };
