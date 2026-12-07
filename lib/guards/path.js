'use strict';
// Path traversal: user text that makes a file path leave the folder the app meant
// (../../etc/passwd, an absolute path the user chose, a NUL byte). Names like "report.pdf",
// Arabic names, or "a/../b" that stays inside never fire. Hooked: fs (callback, sync, promises).
const fs = require('node:fs');
const nodePath = require('node:path');
const BACKSLASH = String.fromCharCode(92);
const { fileURLToPath } = require('node:url');
const { syncBuiltinESMExports } = require('node:module');
const engine = require('../engine');
const { current } = require('../context');
const { patch } = require('./load');

const ONE_PATH = ['readFile', 'writeFile', 'appendFile', 'open', 'createReadStream', 'createWriteStream', 'unlink',
  'rm', 'rmdir', 'readdir', 'opendir', 'mkdir', 'stat', 'lstat', 'access', 'truncate', 'chmod', 'readlink'];
const TWO_PATHS = ['rename', 'copyFile', 'cp', 'symlink', 'link'];
const PROMISE_ONE = ['readFile', 'writeFile', 'appendFile', 'open', 'unlink', 'rm', 'rmdir', 'readdir', 'opendir',
  'mkdir', 'stat', 'lstat', 'access', 'truncate', 'chmod', 'readlink'];

function asText(target) {
  if (typeof target === 'string') return target;
  if (Buffer.isBuffer(target)) return target.toString('utf8');
  if (target instanceof URL && target.protocol === 'file:') {
    try { return fileURLToPath(target); } catch { return null; }
  }
  return null;
}

function check(target) {
  const inputs = current();
  if (!inputs) return;
  const text = asText(target);
  if (text === null) return;
  const suspects = inputs.derived('path_users', (strings) => strings.filter((s) => /\0|\.\.|^[/\\~]|^[A-Za-z]:[\\/]|%/.test(s)));
  if (!suspects.length) return;
  const finding = engine.checkPath(text, suspects) || joinedEscape(text, suspects);
  if (finding) inputs.handle(finding);
}

function safeDecode(value) {
  try { return decodeURIComponent(value); } catch { return value; }
}

/**
 * path.join / path.resolve normalise "uploads/../../etc/passwd" to "/etc/passwd", so the user's text is
 * no longer in the path. A value that climbs out ("../../etc/passwd") and whose remaining tail ends the
 * path is the same attack. "a/../b" stays inside after normalising and never fires.
 */
function joinedEscape(text, suspects) {
  const target = `/${text.replaceAll(BACKSLASH, '/')}`;
  for (const value of suspects) {
    for (const variant of new Set([value, safeDecode(value)])) {
      const normal = nodePath.posix.normalize(variant.replaceAll(BACKSLASH, '/'));
      if (!normal.startsWith('../')) continue;
      const tail = normal.replace(/^(\.\.\/)+/, '');
      if (tail && target.endsWith(`/${tail}`)) return { kind: 'path-traversal', location: 'file', detail: 'dot-dot' };
    }
  }
  return null;
}

const guard = (count) => (original) => function guarded(...args) {
  for (let i = 0; i < count; i += 1) check(args[i]);
  return original.apply(this, args);
};

function install() {
  const done = [];
  for (const name of ONE_PATH) {
    if (patch(fs, name, guard(1))) done.push(`fs.${name}`);
    if (patch(fs, `${name}Sync`, guard(1))) done.push(`fs.${name}Sync`);
  }
  for (const name of TWO_PATHS) {
    if (patch(fs, name, guard(2))) done.push(`fs.${name}`);
    if (patch(fs, `${name}Sync`, guard(2))) done.push(`fs.${name}Sync`);
  }
  for (const name of PROMISE_ONE) if (patch(fs.promises, name, guard(1))) done.push(`fs.promises.${name}`);
  for (const name of TWO_PATHS) if (patch(fs.promises, name, guard(2))) done.push(`fs.promises.${name}`);
  syncBuiltinESMExports();
  return done;
}

module.exports = { install, check };
