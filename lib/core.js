'use strict';
// What every adapter shares: the decisions, the log line, the blocked response and the ban list.
// Adapters (Express, Fastify, Koa, Hono, fetch, http) only translate their request into plain facts.
const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const context = require('./context');
const detect = require('./detect');
const { BanList, bannable } = require('./ban');
const { explain } = require('./messages');

// captured before the path guard patches fs, so writing the events file is never checked
const appendFileSync = fs.appendFileSync;

const MODES = ['monitor', 'block'];
const BLOCK_STATUS = 403;
const DEFAULT_BAN_MINUTES = 15;
const DEFAULT_BLOCK_MESSAGE = 'تم رفض الطلب لأسباب أمنية. / Request blocked for security reasons.';
const DEFAULT_BAN_MESSAGE = 'تم إيقاف طلباتك مؤقتًا بسبب محاولات مريبة متكررة. حاول تاني بعد {minutes} دقيقة. / '
  + 'Your requests are paused after repeated suspicious attempts. Try again in {minutes} minutes.';
const PROXY_HEADERS = ['cf-connecting-ip', 'x-forwarded-for', 'x-real-ip'];

let installed = null;
function installGuards() {
  if (installed) return [];
  installed = [];
  for (const name of ['sql', 'command', 'path', 'ssrf', 'mongo']) {
    installed.push(...require(`./guards/${name}`).install());
  }
  return installed;
}

class Engine {
  constructor(options = {}) {
    const {
      mode = 'monitor', logger = console, onFinding = null, guardQueries = true, blockMessage, banAfter = 0,
      banMinutes = DEFAULT_BAN_MINUTES, banMessage, clientIpHeader, trustedProxies = 1, eventsFile = null,
    } = options;
    if (!MODES.includes(mode)) throw new Error(`mode must be one of ${MODES.join(', ')}, got ${mode}`);
    this.mode = mode;
    this.logger = logger;
    this.onFinding = onFinding;
    this.guardQueries = guardQueries;
    this.blockMessage = blockMessage || DEFAULT_BLOCK_MESSAGE;
    this.banMessage = banMessage || DEFAULT_BAN_MESSAGE;
    this.bans = new BanList(banAfter, banMinutes);
    this.clientIpHeader = clientIpHeader ? clientIpHeader.toLowerCase() : null;
    this.trustedProxies = Math.max(1, trustedProxies);
    this.eventsFile = eventsFile;
    this.proxyWarned = false;
    if (guardQueries) installGuards();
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
    if (this.proxyWarned || !this.bans.enabled || this.clientIpHeader) return;
    const behind = PROXY_HEADERS.filter((h) => h in headers);
    if (behind.length || !bannable(peer)) {
      this.proxyWarned = true;
      this.logger.warn(`wiqa: banAfter is set but requests arrive through a proxy (${peer}), so every user shares one `
        + `address. Set clientIpHeader: '${behind[0] || 'x-forwarded-for'}', or bans may hit everyone (loopback is never banned).`);
    }
  }

  static newReference() { return crypto.randomBytes(4).toString('hex'); }

  scanRequest({ queryPairs = [], body, formPairs = [] }) {
    const findings = detect.scanQuery(queryPairs);
    findings.push(...detect.scanForm(formPairs));
    if (body !== undefined && body !== null && typeof body === 'object' && !Buffer.isBuffer(body)) {
      findings.push(...detect.scanJson(body));
    }
    return findings;
  }

  event(action, kind, detail, path, ip, ref) {
    if (!this.eventsFile) return;
    const line = JSON.stringify({
      time: new Date().toISOString().replace(/\.\d{3}Z$/, '+00:00'), action, kind, detail,
      path: String(path).slice(0, 300), ip: ip || '-', ref,
    });
    try {
      appendFileSync(this.eventsFile, `${line}\n`, 'utf8');
    } catch (error) { // a full disk must not take the app down
      this.logger.error(`wiqa: cannot write eventsFile ${this.eventsFile}: ${error.message}`);
    }
  }

  report(finding, path, ip, ref) {
    const text = explain(finding);
    this.logger.warn(`wiqa ${this.mode} ${finding.kind} ${path} ${finding.location} op=${finding.detail} `
      + `ip=${ip || '-'} ref=${ref} | ${text.ar} | الحل: ${text.fix_ar}`);
    this.event(this.mode === 'block' ? 'blocked' : 'seen', finding.kind, finding.detail, path, ip, ref);
    if (this.onFinding) this.onFinding(finding, path);
  }

  recordAttack(ip, path, ref) {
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

  /**
   * Everything before the app runs. facts: {path, headers (lower-case names), peer, queryPairs, query, body}.
   * Returns {response} to send instead of running the app, or {inputs, ref, ip, path, finish}.
   */
  begin(facts) {
    const { path = '/', headers = {}, peer = null } = facts;
    this.checkProxySetup(headers, peer);
    const ip = this.clientIp(headers, peer);
    const ref = Engine.newReference();
    const secondsLeft = this.banSecondsLeft(ip);
    if (secondsLeft) return { response: this.bannedResponse(secondsLeft, ref) };

    const findings = this.scanRequest(facts);
    for (const finding of findings) this.report(finding, path, ip, ref);
    if (findings.length && this.mode === 'block') {
      this.recordAttack(ip, path, ref);
      return { response: this.blockedResponse(findings[0], ref) };
    }
    let attacked = findings.length > 0;
    let inputs = null;
    if (this.guardQueries) {
      inputs = context.collect(facts);
      inputs.mode = this.mode;
      inputs.report = (finding) => { attacked = true; this.report(finding, path, ip, ref); };
    }
    let finished = false;
    const finish = () => {
      if (finished) return;
      finished = true;
      if (attacked) this.recordAttack(ip, path, ref);
    };
    return { inputs, ref, ip, path, finish };
  }
}

module.exports = { Engine, installGuards, MODES, DEFAULT_BLOCK_MESSAGE };
