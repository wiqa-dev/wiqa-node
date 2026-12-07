'use strict';
// Temporary bans for clients that keep attacking. Off unless banAfter is set. In memory, per process.
const net = require('node:net');

const MAX_TRACKED = 100_000;

function bannable(ip) {
  if (!ip || !net.isIP(ip)) return false;
  const plain = ip.replace(/^::ffff:/i, '');
  return !(plain === '::1' || plain.startsWith('127.'));
}

class BanList {
  constructor(banAfter, banMinutes, clock = () => performance.now() / 1000) {
    this.banAfter = Math.max(0, Math.trunc(banAfter || 0));
    this.seconds = Math.max(1, Number(banMinutes) * 60);
    this.clock = clock;
    this.entries = new Map();
  }

  get enabled() { return this.banAfter > 0; }

  remaining(ip, key) {
    if (!this.enabled || !ip) return 0;
    const entry = this.entries.get(key || ip);
    return entry ? Math.max(0, entry.bannedUntil - this.clock()) : 0;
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
      return true;
    }
    return false;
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

module.exports = { BanList, bannable };
