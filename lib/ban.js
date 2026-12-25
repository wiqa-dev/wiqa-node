'use strict';
// Temporary bans for clients that keep attacking. Off unless banAfter is set. Attacks are counted in memory, per
// process. With bansFile a ban itself is written down, so it survives a restart and holds in every process that
// uses the same file (wiqa-python writes the same format).
const fs = require('node:fs');
const net = require('node:net');

const MAX_TRACKED = 100_000;

function bannable(ip) {
  if (!ip || !net.isIP(ip)) return false;
  const plain = ip.replace(/^::ffff:/i, '');
  return !(plain === '::1' || plain.startsWith('127.'));
}

const { existsSync, statSync, readFileSync, writeFileSync, appendFileSync, renameSync, openSync, readSync, closeSync } = fs;

/** One line per ban, "<until, in epoch seconds> <address>". Lines are only added, so processes can share it. */
class BansFile {
  static CHECK_EVERY = 1_000; // ms
  static MAX_SIZE = 1_000_000; // over this, a process that starts drops the bans that ended

  constructor(path, logger = console) {
    Object.assign(this, { path, logger, readTo: 0, next: 0, warned: false });
    this.attempt(() => {
      if (existsSync(path) && statSync(path).size > BansFile.MAX_SIZE) this.shorten();
      appendFileSync(path, ''); // a path that cannot be written shows at startup, not at the first ban
    });
  }

  attempt(work) {
    try { return work(); } catch (error) {
      if (!this.warned) this.logger.error(`wiqa: bansFile ${this.path} cannot be used, bans stay in memory: ${error.message}`);
      this.warned = true;
      return undefined;
    }
  }

  static parse(text) {
    return text.split('\n').map((line) => line.trim().split(' ')).map(([until, ip]) => [Number(until), ip])
      .filter(([until, ip]) => until * 1000 > Date.now() && bannable(ip));
  }

  shorten() {
    const kept = BansFile.parse(readFileSync(this.path, 'latin1')).map(([until, ip]) => `${until} ${ip}\n`);
    const short = `${this.path}.${process.pid}`;
    writeFileSync(short, kept.join(''));
    renameSync(short, this.path);
  }

  add(ip, seconds) { this.attempt(() => appendFileSync(this.path, `${Math.round(Date.now() / 1000 + seconds)} ${ip}\n`)); }

  /** Bans written since the last look: [seconds left, address]. */
  fresh() {
    const now = performance.now();
    if (now < this.next) return [];
    this.next = now + BansFile.CHECK_EVERY;
    return this.attempt(() => {
      const size = existsSync(this.path) ? statSync(this.path).size : 0;
      if (size === this.readTo) return [];
      if (size < this.readTo) this.readTo = 0;
      const data = Buffer.alloc(size - this.readTo);
      const file = openSync(this.path, 'r');
      let got;
      try { got = readSync(file, data, 0, data.length, this.readTo); } finally { closeSync(file); }
      const whole = data.subarray(0, data.subarray(0, got).lastIndexOf(10) + 1); // another process may be in mid-line
      this.readTo += whole.length;
      return BansFile.parse(whole.toString('latin1')).map(([until, ip]) => [until - Date.now() / 1000, ip]);
    }) || [];
  }
}

class BanList {
  constructor(banAfter, banMinutes, clock = () => performance.now() / 1000, file = null) {
    this.banAfter = Math.max(0, Math.trunc(banAfter || 0));
    this.seconds = Math.max(1, Number(banMinutes) * 60);
    this.clock = clock;
    this.entries = new Map();
    this.file = this.banAfter ? file : null;
  }

  get enabled() { return this.banAfter > 0; }

  remaining(ip, key) {
    if (!this.enabled || !ip) return 0;
    if (this.file) this.readFile();
    const entry = this.entries.get(key || ip);
    return entry ? Math.max(0, entry.bannedUntil - this.clock()) : 0;
  }

  readFile() {
    for (const [left, ip] of this.file.fresh()) {
      const now = this.clock();
      const entry = this.entries.get(ip) || { strikes: this.banAfter, windowStart: now, bannedUntil: 0 };
      this.entries.set(ip, { ...entry, bannedUntil: Math.max(entry.bannedUntil, now + Math.min(left, this.seconds)) });
    }
  }

  /** Count one attacking request. True when this strike starts a ban. */
  strike(ip, key) {
    if (!this.enabled || !bannable(ip)) return false;
    const k = key || ip;
    const now = this.clock();
    let entry = this.entries.get(k);
    if (!entry || (now - entry.windowStart > this.seconds && entry.bannedUntil <= now)) {
      if (this.entries.size >= MAX_TRACKED) this.prune(now);
      entry = { strikes: 0, windowStart: now, bannedUntil: 0 };
      this.entries.set(k, entry);
    }
    entry.strikes += 1;
    if (entry.strikes >= this.banAfter && entry.bannedUntil <= now) {
      entry.bannedUntil = now + this.seconds;
      this.file?.add(k, this.seconds);
      return true;
    }
    return false;
  }

  /** Count one that is only about to happen. The seconds key is stopped for when it may not, or 0. */
  attempt(ip, key) {
    if (!this.enabled || !bannable(ip)) return 0;
    this.strike(ip, key);
    const { strikes, bannedUntil } = this.entries.get(key);
    return strikes > this.banAfter ? Math.max(1, bannedUntil - this.clock()) : 0;
  }

  /** An attempt that turned out harmless does not count, nor do those before it when they are forgiven. */
  takeBack(key, forgive = false) {
    const entry = this.entries.get(key);
    if (!entry) return;
    if (forgive || entry.strikes <= 1) this.entries.delete(key);
    else Object.assign(entry, { strikes: Math.min(entry.strikes, this.banAfter) - 1, bannedUntil: 0 });
  }

  /** Forget the count for key unless it is banned (a successful login after a typo). */
  forgive(key) {
    const entry = key && this.entries.get(key);
    if (entry && entry.bannedUntil <= this.clock()) this.entries.delete(key);
  }

  prune(now) {
    for (const [k, e] of this.entries) {
      if (e.bannedUntil <= now && now - e.windowStart > this.seconds) this.entries.delete(k);
    }
    if (this.entries.size >= MAX_TRACKED) {
      const oldest = [...this.entries].sort((a, b) => a[1].windowStart - b[1].windowStart);
      for (const [k] of oldest.slice(0, MAX_TRACKED / 10)) this.entries.delete(k);
    }
  }
}

module.exports = { BanList, BansFile, bannable };
