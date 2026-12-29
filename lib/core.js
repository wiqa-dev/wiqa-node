'use strict';
// What every adapter shares: the decisions, the log line, the blocked response and the ban list.
// Adapters (Express, Fastify, Koa, Hono, fetch, http) only translate their request into plain facts.
const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const context = require('./context');
const redirect = require('./redirect');
const mass = require('./mass');
const loggedPath = require('./logged-path');
const allow = require('./allow');
const detect = require('./detect');
const { BanList, BansFile, bannable } = require('./ban');
const { explain } = require('./messages');
const responseChecks = require('./response');
const crossSite = require('./cross-site');
const upload = require('./upload');

// captured before the path guard patches fs, so writing the events file is never checked
const appendFileSync = fs.appendFileSync;

const MODES = ['monitor', 'block'];
const BLOCK_STATUS = 403;
const DEFAULT_BAN_MINUTES = 15;
const DEFAULT_BLOCK_MESSAGE = 'تم رفض الطلب لأسباب أمنية. / Request blocked for security reasons.';
const DEFAULT_BAN_MESSAGE = 'تم إيقاف طلباتك مؤقتًا بسبب محاولات مريبة متكررة. حاول تاني بعد {minutes} دقيقة. / '
  + 'Your requests are paused after repeated suspicious attempts. Try again in {minutes} minutes.';
const PROXY_HEADERS = ['cf-connecting-ip', 'x-forwarded-for', 'x-real-ip'];
const DEFAULT_LOGIN_MINUTES = 15;
const DEFAULT_LOGIN_MESSAGE = 'محاولات دخول غلط كتير. حاول تاني بعد {minutes} دقيقة. / '
  + 'Too many failed sign-in attempts. Try again in {minutes} minutes.';
const DEFAULT_ERROR_MESSAGE = 'حصل خطأ في السيرفر. / Something went wrong on our side.';
const LOCKED_STATUS = 429;
const ERROR_STATUS = 500;
const LOGIN_SPRAY_FACTOR = 4; // failures across all accounts from one address, before its sign-ins lock
const MAX_WARNED = 1_000;

let installed = null;
// Ordinary requests never use a reference. Keep its random value until a log or response needs it.
class RequestState {
  #ref;
  #mode;
  constructor(mode) { this.#mode = mode; }
  get ref() {
    if (this.#ref === undefined) {
      try { this.#ref = Engine.newReference(); } catch (error) {
        if (this.#mode !== 'monitor') throw error;
        context.fault('reference', error);
        this.#ref = '-';
      }
    }
    return this.#ref;
  }
}

function installGuards() {
  if (installed) return [];
  installed = [];
  for (const name of ['sql', 'command', 'path', 'ssrf', 'mongo', 'unsafe', 'template', 'xml', 'upload']) {
    installed.push(...require(`./guards/${name}`).install());
  }
  return installed;
}

// maxBody and peer are read by the adapters
const OPTIONS = ['mode', 'logger', 'onFinding', 'guardQueries', 'blockMessage', 'banAfter', 'banMinutes', 'banMessage',
  'clientIpHeader', 'trustedProxies', 'eventsFile', 'bansFile', 'loginLimit', 'loginMinutes', 'hideErrors', 'maxUpload', 'maxBody',
  'crossSite', 'trustedOrigins', 'redirectHosts', 'massAssignment', 'internalHosts', 'htmlFields', 'paths', 'hidePaths', 'peer'];
const letters = (name) => name.toLowerCase().replace(/[^a-z]/g, '');

/** A misspelled option would leave its protection off with nobody knowing. */
function warnUnknown(options, logger) {
  for (const name of Object.keys(options)) {
    if (OPTIONS.includes(name)) continue;
    const meant = OPTIONS.find((known) => letters(known) === letters(name));
    logger.warn(`wiqa: there is no option '${name}', so it does nothing.${meant ? ` Did you mean '${meant}'?` : ''}`
      + `${name === 'user' ? ' Call wiqa.setUser(id) where the app signs the user in.' : ''}`);
  }
}

class Engine {
  constructor(options = {}) {
    const {
      mode = 'monitor', logger = console, onFinding = null, guardQueries = true, blockMessage, banAfter = 0,
      banMinutes = DEFAULT_BAN_MINUTES, banMessage, clientIpHeader, trustedProxies = 1, eventsFile = null, bansFile = null,
      loginLimit = 0, loginMinutes = DEFAULT_LOGIN_MINUTES, hideErrors = true, maxUpload = upload.DEFAULT_MAX_UPLOAD,
      crossSite: crossSiteMode = 'log', trustedOrigins = [], redirectHosts = [], massAssignment = 'log',
      internalHosts = [], htmlFields = {}, paths = {}, hidePaths = [],
    } = options;
    if (!MODES.includes(mode)) throw new Error(`mode must be one of ${MODES.join(', ')}, got ${mode}`);
    if (!mass.MODES.includes(massAssignment)) {
      throw new Error(`massAssignment must be one of ${mass.MODES.join(', ')}, got ${massAssignment}`);
    }
    if (!crossSite.CROSS_SITE_MODES.includes(crossSiteMode)) {
      throw new Error(`crossSite must be one of ${crossSite.CROSS_SITE_MODES.join(', ')}, got ${crossSiteMode}`);
    }
    warnUnknown(options, logger);
    this.logins = new BanList(loginLimit, loginMinutes);
    this.loginSprays = new BanList(loginLimit ? loginLimit * LOGIN_SPRAY_FACTOR : 0, loginMinutes);
    this.formMistakes = new BanList(loginLimit ? 1 : 0, loginMinutes);
    this.hideErrors = hideErrors;
    this.maxUpload = maxUpload;
    this.crossSite = crossSiteMode;
    this.trustedOrigins = crossSite.normalizeOrigins(trustedOrigins);
    this.redirectHosts = redirect.normalizeHosts(redirectHosts); // other sites the app may send visitors to
    this.massAssignment = massAssignment;
    this.internalHosts = allow.normalizeInternalHosts(internalHosts);
    this.allowsHtml = allow.htmlRule(htmlFields);
    this.pathRule = allow.pathRules(paths);
    this.loggedPath = loggedPath.hider(hidePaths);
    this.spared = false; // true for the engine that only watches, see at()
    this.watching = null;
    this.warned = new Set();
    this.mode = mode;
    this.logger = logger;
    this.onFinding = onFinding;
    this.guardQueries = guardQueries;
    this.blockMessage = blockMessage || DEFAULT_BLOCK_MESSAGE;
    this.banMessage = banMessage || DEFAULT_BAN_MESSAGE;
    // in monitor mode nobody is banned, so nothing is written that a later switch to block would enforce
    this.bans = new BanList(banAfter, banMinutes, undefined, bansFile && banAfter && mode === 'block' ? new BansFile(bansFile, logger) : null);
    this.clientIpHeader = clientIpHeader ? clientIpHeader.toLowerCase() : null;
    this.trustedProxies = Math.max(1, trustedProxies);
    this.eventsFile = eventsFile;
    this.proxyWarned = false;
    if (guardQueries) installGuards();
    require('./guards/unsafe').setLogger(logger);
  }

  /** The engine for one path: this one, or on a path set to 'monitor' the same one refusing nothing and counting nobody. */
  at(path) {
    if (this.spared || this.mode !== 'block' || !this.pathRule(path)?.monitor) return this;
    this.watching ||= Object.assign(Object.create(this), { mode: 'monitor', spared: true });
    return this.watching;
  }

  /** The names of the checks that only log on this path, or null. */
  easedOn(path) {
    const kinds = this.pathRule(path)?.kinds;
    return kinds?.size ? kinds : null;
  }

  clientIp(headers, peer) {
    if (this.clientIpHeader) {
      // each proxy appends what it saw, so the trustworthy entry is counted from the right
      const entries = String(headers[this.clientIpHeader] || '').split(',').map((e) => e.trim()).filter(Boolean);
      const chosen = entries[entries.length - Math.min(this.trustedProxies, entries.length)];
      if (chosen && net.isIP(chosen)) return chosen;
    }
    return peer || null;
  }

  checkProxySetup(headers, peer) {
    if (this.proxyWarned || (!this.bans.enabled && !this.logins.enabled) || this.clientIpHeader) return;
    const behind = PROXY_HEADERS.filter((h) => h in headers);
    if (behind.length || !bannable(peer)) {
      this.proxyWarned = true;
      this.logger.warn(`wiqa: banAfter or loginLimit is set but requests arrive through a proxy (${peer}), so every user shares one `
        + `address. Set clientIpHeader: '${behind[0] || 'x-forwarded-for'}', or bans may hit everyone (loopback is never banned).`);
    }
  }

  static newReference() { return crypto.randomBytes(4).toString('hex'); }

  scanRequest({ path = '/', queryPairs = [], body, formPairs = [], uploads = [] }) {
    const findings = detect.scanRequest({ queryPairs, formPairs, body }, upload.checkUploads(uploads));
    return findings.filter((finding) => !this.allowsHtml(path, finding));
  }

  event(action, kind, detail, path, ip, ref) {
    if (!this.eventsFile) return;
    const line = JSON.stringify({
      time: new Date().toISOString().replace(/\.\d{3}Z$/, '+00:00'), action, kind, detail,
      path: this.loggedPath(path), ip: ip || '-', ref,
    });
    try {
      appendFileSync(this.eventsFile, `${line}\n`, 'utf8');
    } catch (error) { // a full disk must not take the app down
      this.logger.error(`wiqa: cannot write eventsFile ${this.eventsFile}: ${error.message}`);
    }
  }

  /** What is wrong with a whole answer is found at its path, which is hidden there too. */
  logged(finding, path) { return finding.location === path ? { ...finding, location: this.loggedPath(path) } : finding; }

  report(finding, path, ip, ref) {
    const shown = this.logged(finding, path);
    const text = explain(shown);
    this.logger.warn(`wiqa ${this.mode} ${finding.kind} ${this.loggedPath(path)} ${shown.location} op=${finding.detail} `
      + `ip=${ip || '-'} ref=${ref} | ${text.ar} | الحل: ${text.fix_ar}`);
    this.event(this.mode === 'block' ? 'blocked' : 'seen', finding.kind, finding.detail, path, ip, ref);
    if (this.onFinding) this.onFinding(finding, path);
  }

  recordAttack(ip, path, ref) {
    if (this.spared) return;
    if (this.bans.strike(ip)) {
      const minutes = Math.round(this.bans.seconds / 60);
      const action = this.mode === 'block' ? 'banned' : 'would-ban';
      this.logger.warn(`wiqa ${this.mode} ${action} ip=${ip} minutes=${minutes} ref=${ref} (after ${this.bans.banAfter} attacks)`);
      this.event(action, 'ban', String(minutes), path, ip, ref);
    }
  }

  banSecondsLeft(ip) { return this.mode === 'block' ? this.bans.remaining(ip) : 0; }

  static json(status, payload, extra = {}) {
    const body = Buffer.from(JSON.stringify(payload), 'utf8');
    return { status, headers: { 'content-type': 'application/json; charset=utf-8', 'content-length': String(body.length), ...extra }, body };
  }

  blockedResponse(finding, ref) {
    return Engine.json(BLOCK_STATUS, { detail: this.blockMessage, error: 'blocked_by_wiqa', kind: finding.kind, reference: ref });
  }

  bannedResponse(secondsLeft, ref) {
    const minutes = Math.max(1, Math.round(secondsLeft / 60));
    return Engine.json(BLOCK_STATUS, {
      detail: this.banMessage.replaceAll('{minutes}', String(minutes)), error: 'banned_by_wiqa', reference: ref,
    }, { 'retry-after': String(Math.trunc(secondsLeft) + 1) });
  }

  // ---- login brute force ----

  /**
   * What a login counts for: all of its address, and each account it names. Not the path: "/login", "/LOGIN" and
   * "/login/" may all lead to the same page.
   */
  loginCounts(ip, path, accounts) {
    // what is only watched, on one path or in monitor mode, locks nobody out elsewhere
    const from = this.loginLocks(path) ? ip : `watched ${ip}`;
    return [[this.loginSprays, from], ...(accounts.length ? accounts : ['']).map((account) => [this.logins, `${from} ${account}`])];
  }

  loginLocks(path) { return this.mode === 'block' && !this.easedOn(path)?.has('brute-force'); }

  /** Counts this login before it is tried, so that many at once cannot all slip by. The seconds it is locked for, or 0. */
  loginLockedSeconds(ip, path, accounts) {
    if (!this.loginLocks(path)) return 0;
    const counts = this.loginCounts(ip, path, accounts);
    for (const [i, [list, key]] of counts.entries()) {
      const seconds = list.attempt(ip, key);
      if (seconds) {
        for (const [before, its] of counts.slice(0, i)) before.takeBack(its);
        return seconds;
      }
    }
    return 0;
  }

  /**
   * A login attempt finished with this status (0: nobody knows, the count stays). Two counts per address: failures for
   * one account (a success on that account clears them, so typos are forgiven), and all failures whatever the account,
   * never cleared, with a higher limit: logging into your own account between guesses at someone else's, or trying
   * many accounts, still locks. A 400 for secrets that were tried on an account before is a mistake in another field of the
   * form: it does not count for that account, only for the address.
   */
  recordLogin(ip, path, status, ref, accounts = [], mark = '') {
    const worked = status >= 200 && status < 300;
    const failed = !status || responseChecks.LOGIN_FAILURE_STATUS.includes(status);
    let counts = this.loginCounts(ip, path, accounts);
    const forgiven = worked && accounts.length === 1; // with several, nobody knows whose login worked
    let locked = false;
    if (mark && responseChecks.FORM_MISTAKE_STATUS.includes(status)) {
      const again = counts.filter(([list, key]) => list === this.logins && !this.formMistakes.strike(ip, `${key} ${mark}`));
      if (this.loginLocks(path)) for (const [list, key] of again) list.takeBack(key);
      counts = counts.filter((one) => !again.includes(one));
    }
    if (this.loginLocks(path)) {
      if (failed) locked = counts.some(([list, key]) => list.remaining(ip, key) > 0);
      else for (const [list, key] of counts) list.takeBack(key, forgiven && list === this.logins);
    } else if (failed && status) {
      locked = counts.map(([list, key]) => list.strike(ip, key)).includes(true);
    } else if (forgiven) {
      this.logins.forgive(counts[1][1]);
    }
    if (locked) {
      const action = this.mode === 'block' ? 'login-locked' : 'would-lock-login';
      this.logEvent({ kind: 'brute-force', location: path, detail: action }, path, ip, ref);
    }
  }

  loginLockedResponse(secondsLeft, ref) {
    const minutes = Math.max(1, Math.round(secondsLeft / 60));
    return Engine.json(LOCKED_STATUS, {
      detail: DEFAULT_LOGIN_MESSAGE.replaceAll('{minutes}', String(minutes)), error: 'login_locked_by_wiqa', reference: ref,
    }, { 'retry-after': String(Math.trunc(secondsLeft) + 1) });
  }

  // ---- cross-site requests ----

  /** A forged cross-site request. Returned only when it must be blocked; otherwise just logged. */
  crossSiteCheck(method, headers, path, ip, ref) {
    if (this.crossSite === 'off') return null;
    const finding = crossSite.check(method, headers, this.trustedOrigins);
    if (!finding) return null;
    if (this.crossSite === 'block' && this.mode === 'block' && !this.easedOn(path)?.has(finding.kind)) return finding;
    this.logEvent(finding, path, ip, ref instanceof RequestState ? ref.ref : ref);
    return null;
  }

  // ---- error leaks and settings ----

  /** Log a 5xx body that shows internals. True when it must be replaced (block mode). */
  leakedError(body, path, ip, ref) {
    const detail = responseChecks.leakDetail(body);
    if (!detail) return false;
    this.logEvent({ kind: 'error-leak', location: path, detail }, path, ip, ref);
    return this.at(path).mode === 'block' && this.hideErrors && !this.easedOn(path)?.has('error-leak');
  }

  errorResponse(ref) {
    return Engine.json(ERROR_STATUS, { detail: DEFAULT_ERROR_MESSAGE, error: 'server_error', reference: ref });
  }

  /** Warn once per process about risky cookies and CORS. headers: anything headerPairs() reads. */
  checkSettings(headers, https, path, extra) {
    const pairs = responseChecks.headerPairs(headers);
    if (extra) pairs.push(...responseChecks.headerPairs(extra));
    for (const [key, detail] of responseChecks.headerWarnings(pairs, https)) {
      if (!this.warned.has(key) && this.warned.size < MAX_WARNED) {
        this.warned.add(key);
        this.logEvent({ kind: 'misconfig', location: path, detail }, path, null, '-');
      }
    }
  }

  /** A weakness in the app's code: logged once per process per place, never blocked. */
  notice(finding, path, ip, ref) {
    const key = `${finding.kind}|${finding.location}|${finding.detail}`;
    if (!this.warned.has(key) && this.warned.size < MAX_WARNED) {
      this.warned.add(key);
      this.logEvent(finding, path, ip, ref);
    }
  }

  /** Log a finding that is not an attack by this client (no strike). */
  logEvent(finding, path, ip, ref) {
    const text = explain(this.logged(finding, path));
    this.logger.warn(`wiqa ${this.mode} ${finding.kind} ${this.loggedPath(path)} op=${finding.detail} ip=${ip || '-'} ref=${ref} `
      + `| ${text.ar} | الحل: ${text.fix_ar}`);
    this.event('warning', finding.kind, finding.detail, path, ip, ref);
    if (this.onFinding) this.onFinding(finding, path);
  }

  /**
   * Everything before the app runs. facts: {path, headers (lower-case names), peer, queryPairs, query, body}.
   * Returns {response} to send instead of running the app, or {inputs, ref, ip, path, finish}.
   */
  begin(facts) {
    // a mistake of wiqa's own at the door: in monitor mode the request goes on, unwatched
    return this.at(facts.path || '/').decide(facts) || { inputs: null, ref: '', ip: null, path: facts.path, finish() {}, https: false };
  }

  decide(facts) {
    const { path = '/', headers = {}, peer = null, method = 'GET', body, formPairs = [], uploads = [] } = facts;
    this.checkProxySetup(headers, peer);
    const ip = this.clientIp(headers, peer);
    const state = new RequestState(this.mode);
    const eased = this.easedOn(path);
    const secondsLeft = this.banSecondsLeft(ip);
    if (secondsLeft) return { response: this.bannedResponse(secondsLeft, state.ref) };

    const forged = this.crossSiteCheck(method, headers, path, ip, state);
    if (forged) {
      this.report(forged, path, ip, state.ref);
      return { response: this.blockedResponse(forged, state.ref) };
    }

    if (facts.uninspected) this.notice({ kind: 'oversized-input', location: 'body', detail: facts.uninspected }, path, ip, state.ref);
    if (facts.oversized && eased?.has('oversized-input')) {
      this.logEvent({ kind: 'oversized-input', location: 'body', detail: facts.oversized }, path, ip, state.ref);
    } else if (facts.oversized) {
      const finding = { kind: 'oversized-input', location: 'body', detail: facts.oversized };
      this.report(finding, path, ip, state.ref);
      if (this.mode === 'block') {
        this.recordAttack(ip, path, state.ref);
        return { response: this.blockedResponse(finding, state.ref) };
      }
    }

    const pairs = [...formPairs, ...uploads.map((u) => [`${u.field}.filename`, u.filename])];
    const scanFacts = { ...facts, formPairs: pairs };
    const loginAttempt = responseChecks.isLoginAttempt(body, pairs);
    const accounts = loginAttempt ? responseChecks.loginAccounts(body, pairs) : [];
    const mark = loginAttempt ? responseChecks.loginMark(body, pairs, accounts) : '';
    const locked = loginAttempt ? this.loginLockedSeconds(ip, path, accounts) : 0;
    if (locked) return { response: this.loginLockedResponse(locked, state.ref) };

    const found = this.scanRequest(scanFacts);
    const findings = eased ? found.filter((finding) => !allow.spares(eased, finding)) : found;
    const spared = eased ? found.filter((finding) => allow.spares(eased, finding)) : [];
    for (const finding of spared) this.logEvent(finding, path, ip, state.ref);
    for (const finding of findings) this.report(finding, path, ip, state.ref);
    if (findings.length && this.mode === 'block') {
      this.recordAttack(ip, path, state.ref);
      return { response: this.blockedResponse(findings[0], state.ref) };
    }
    let attacked = findings.length > 0;
    let inputs = null;
    if (this.guardQueries) {
      inputs = context.lazily(scanFacts);
      inputs.mode = this.mode;
      inputs.eased = eased;
      inputs.unread = Boolean(facts.uninspected || facts.oversized);
      inputs.hostHeaders = { host: headers.host, 'x-forwarded-host': headers['x-forwarded-host'] };
      inputs.massAssignment = this.massAssignment;
      inputs.internalHosts = this.internalHosts;
      inputs.allows = (finding) => this.allowsHtml(path, finding);
      inputs.massBody = body;
      inputs.massPairs = formPairs;
      inputs.warn = (finding) => {
        const key = `${finding.kind}|${finding.location}|${finding.detail}`;
        if (!inputs.seen.has(key)) { inputs.seen.add(key); this.logEvent(finding, path, ip, state.ref); }
      };
      inputs.report = (finding) => { attacked = true; this.report(finding, path, ip, state.ref); };
      inputs.notice = (finding) => this.notice(finding, path, ip, state.ref);
      if (inputs.overflow && eased?.has('oversized-input')) {
        this.logEvent({ kind: 'oversized-input', location: 'request', detail: inputs.overflow }, path, ip, state.ref);
      } else if (inputs.overflow) {
        const finding = { kind: 'oversized-input', location: 'request', detail: inputs.overflow };
        this.report(finding, path, ip, state.ref);
        attacked = true;
        if (this.mode === 'block') {
          this.recordAttack(ip, path, state.ref);
          return { response: this.blockedResponse(finding, state.ref) };
        }
      }
    }
    let finished = false;
    /** status: the status the client got (0 when unknown, for example the connection closed). */
    const finish = (status = 0) => {
      if (finished) return;
      finished = true;
      if (attacked) this.recordAttack(ip, path, state.ref);
      if (loginAttempt) this.recordLogin(ip, path, status, state.ref, accounts, mark);
    };
    return Object.assign(state, { inputs, ip, path, finish, https: responseChecks.isHttps(facts.encrypted, headers) });
  }
}

for (const name of ['decide', 'report', 'notice', 'logEvent', 'recordAttack', 'recordLogin', 'leakedError', 'checkSettings']) {
  Engine.prototype[name] = context.harmless(name, Engine.prototype[name]);
}

module.exports = { Engine, installGuards, MODES, DEFAULT_BLOCK_MESSAGE, LOCKED_STATUS };
