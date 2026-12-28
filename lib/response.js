'use strict';
// What the response says about the app: login failures, leaked errors and risky settings.
//
// * Login brute force: a request that carries a password-like field (password, pass, pwd, otp, pin) and
//   is answered 400/401/403 is one failed login. A request without one (an expired token answered 401)
//   is not a login attempt, so a frontend retrying with an old token never locks anyone out.
// * Error leaks: a 5xx response whose body shows a Node stack trace or a database error tells an
//   attacker the code paths, the queries and sometimes secrets.
// * Misconfiguration, warned once per process: session cookies without HttpOnly/Secure, CORS that lets
//   any site send credentials.
const { createHmac, randomBytes } = require('node:crypto');
const { SECRET_KEY, isPlainObject } = require('./context');

const LOGIN_FAILURE_STATUS = [400, 401, 403];
/** Also what a form says about a mistake in any other field. */
const FORM_MISTAKE_STATUS = [400];
const MAX_INSPECTED_ERROR_BODY = 256_000;
const ACCOUNT_KEY = /^(e?-?mail|user(_?name)?|login|phone|mobile|account|identifier|national_?id)$/i;
/** What a second step asks for, by its name or by its look: whoever guesses it sends the same password each time. */
const CODE_KEY = /code|token|otp|pin|answer|secret|2fa|mfa/i;
const SHORT_NUMBER = /^\s*\d{4,8}\s*$/;
const SESSION_COOKIE = /sess|token|auth|jwt|sid|login|remember/i;
const LEAK_PATTERNS = [
  // "at handler (/app/routes/orders.js:42:13)", "at async /app/x.mjs:1:2", also inside JSON or HTML
  // bounded pieces, so an error page that echoes "at a at a ..." cannot make the check slow
  ['stack-frame', /\bat (?:async |new )?(?:[\w$.<>]{1,200}(?: \[as [\w$.<>]{1,100}\])? \()?(?:file:\/\/)?(?:[A-Za-z]:)?[\\/][^\s()"'<>]{0,500}\.(?:[cm]?js|[cm]?ts|jsx|tsx):\d+:\d+/],
  ['database-error', new RegExp([
    'Sequelize(?:Database|UniqueConstraint|ForeignKeyConstraint|Validation)?Error', 'QueryFailedError',
    'PrismaClient(?:KnownRequest|UnknownRequest|Validation|Initialization)Error', 'MongoServerError',
    'MongoNetworkError', 'ER_PARSE_ERROR', 'ER_NO_SUCH_TABLE', 'ER_BAD_FIELD_ERROR', 'ER_ACCESS_DENIED_ERROR',
    'SQLITE_ERROR', 'SQLITE_CONSTRAINT', 'syntax error at or near', 'relation \\\\?"[^"\\\\]+\\\\?" does not exist',
    'You have an error in your SQL syntax',
  ].join('|'))],
];

// Login forms are often nested one level ({user: {email, password}}) or sent as GraphQL variables
// ({query, variables: {input: {email, password}}}), so those levels count too.
const MAX_VARIABLES = 8;
function entries(body) {
  if (!isPlainObject(body)) return [];
  const out = [];
  const take = (node, levels, depth) => {
    for (const [key, value] of Object.entries(node)) {
      out.push([key, value]);
      if (levels > 0 && isPlainObject(value)) take(value, key === 'variables' && depth < MAX_VARIABLES ? levels : levels - 1, depth + 1);
    }
  };
  take(body, 2, 0);
  return out;
}

function isLoginAttempt(body, formPairs = []) {
  return [...formPairs, ...entries(body)].some(([key, value]) => typeof key === 'string' && SECRET_KEY.test(key)
    && value !== null && value !== undefined && value !== '');
}

/** So many different accounts in one request hide the one the app reads: they count as one. */
const MOST_ACCOUNTS = 8;
const MANY_ACCOUNTS = '*';

/** Every account a login attempt names (email, username, phone), lower-cased: nobody knows which one the app reads. */
function loginAccounts(body, formPairs = []) {
  const names = [...formPairs, ...entries(body)]
    .filter(([key, value]) => (typeof value === 'string' || typeof value === 'number') && ACCOUNT_KEY.test(key))
    .map(([, value]) => String(value).trim().toLowerCase().slice(0, 200)).filter(Boolean);
  const accounts = [...new Set(names)];
  return accounts.length > MOST_ACCOUNTS ? [MANY_ACCOUNTS] : accounts;
}

/** Numbers people correct in a form, which no app asks for as a secret. */
const PLAIN_KEY = /(?:zip|(?:zip|post|postal|country|area|city)[ _-]?code|price|amount|quantity|qty|phone|mobile|tel|fax|street|building|floor|apartment|house)(?:[ _-]?(?:number|no))?$/i;
/** Without it an attacker could choose guesses that share a mark. */
const markKey = randomBytes(16);

/**
 * A mark of the secrets a login attempt tries, or '' when it names no account. For the same account after a form mistake
 * they are no new guess. Two bytes of a hash: enough to tell guesses apart, too little to learn the password from.
 */
function loginMark(body, formPairs, accounts) {
  if (!accounts.length || accounts[0] === MANY_ACCOUNTS) return '';
  const tried = [...formPairs, ...entries(body)].filter(([key, value]) => SECRET_KEY.test(key) || (!PLAIN_KEY.test(key)
    && (CODE_KEY.test(key) || ((typeof value === 'string' || typeof value === 'number') && SHORT_NUMBER.test(value)))));
  return createHmac('sha256', markKey).update(JSON.stringify(tried)).digest('hex').slice(0, 4);
}

/** Which kind of internal detail a 5xx body shows, or null. */
function leakDetail(body) {
  const text = (Buffer.isBuffer(body) ? body.toString('utf8', 0, MAX_INSPECTED_ERROR_BODY) : String(body ?? ''))
    .slice(0, MAX_INSPECTED_ERROR_BODY);
  for (const [name, pattern] of LEAK_PATTERNS) if (pattern.test(text)) return name;
  return null;
}

const deleting = (cookie) => /max-age=0|expires=thu, 01 jan 1970/i.test(cookie);

/** [key, detail] for risky response headers. headers: [[name, value]]. Keys deduplicate per process. */
function headerWarnings(headers, https) {
  const warnings = [];
  let allowOrigin;
  let credentials = false;
  for (const [key, raw] of headers) {
    const name = String(key).toLowerCase();
    if (name === 'access-control-allow-origin' && allowOrigin === undefined) allowOrigin = String(raw).trim();
    if (name === 'access-control-allow-credentials' && String(raw).trim().toLowerCase() === 'true') credentials = true;
    if (name !== 'set-cookie') continue;
    const value = String(raw);
    const cookieName = value.split('=', 1)[0].trim();
    if (!SESSION_COOKIE.test(cookieName) || /csrf|xsrf/i.test(cookieName) || deleting(value)) continue;
    const attributes = new Set(value.split(';').slice(1).map((p) => p.trim().split('=', 1)[0].toLowerCase()));
    if (!attributes.has('httponly')) warnings.push([`cookie-httponly-${cookieName}`, `cookie-without-httponly:${cookieName}`]);
    if (https && !attributes.has('secure')) warnings.push([`cookie-secure-${cookieName}`, `cookie-without-secure:${cookieName}`]);
  }
  if (credentials && (allowOrigin === '*' || allowOrigin === 'null')) {
    warnings.unshift([`cors-${allowOrigin}`, `cors-credentials-${allowOrigin}`]);
  }
  return warnings;
}

function isHttps(encrypted, headers = {}) {
  const forwarded = String(headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  return Boolean(encrypted) || forwarded === 'https' || String(headers['cf-visitor'] || '').includes('https');
}

/** [[name, value]] from a header object, a Headers instance or an array of pairs; arrays are flattened. */
function headerPairs(headers) {
  if (!headers) return [];
  if (typeof headers.forEach === 'function' && typeof headers.get === 'function') { // fetch Headers
    const pairs = [];
    headers.forEach((value, name) => { if (name !== 'set-cookie') pairs.push([name, value]); });
    for (const cookie of headers.getSetCookie?.() || []) pairs.push(['set-cookie', cookie]);
    return pairs;
  }
  if (Array.isArray(headers)) {
    if (headers.length && !Array.isArray(headers[0])) { // raw [name, value, name, value]
      const pairs = [];
      for (let i = 0; i + 1 < headers.length; i += 2) pairs.push([headers[i], headers[i + 1]]);
      return pairs;
    }
    return headers;
  }
  return Object.entries(headers).flatMap(([k, v]) => (Array.isArray(v) ? v.map((x) => [k, x]) : [[k, v]]));
}

module.exports = {
  LOGIN_FAILURE_STATUS, FORM_MISTAKE_STATUS, MAX_INSPECTED_ERROR_BODY, isLoginAttempt, loginAccounts, loginMark, leakDetail, headerWarnings, isHttps,
  headerPairs,
};
