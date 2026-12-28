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
  const suspects = inputs.derived('path_users', (strings) => strings.filter((s) => /\0|\.\.|^[/\\~]|^[A-Za-z]:[\\/]|%/.test(s) || isAddress(s)));
  if (!suspects.length) return;
  const finding = engine.checkPath(text, suspects) || joinedEscape(text, suspects) || chosenWhole(text, suspects);
  if (finding) inputs.handle(finding);
}

const LONG_PREFIX = /^[\\/]{2}[?.][\\/]/; // \\?\C:\... and //./C:/... name the same file as C:\...

/** file:///etc/passwd as new URL() reads it: blanks around it and tabs or line breaks inside are dropped. */
function isAddress(value) {
  return /^[\0-\x20]*f[\t\r\n]*i[\t\r\n]*l[\t\r\n]*e[\t\r\n]*:/i.test(value);
}

/** The path such an address stands for: fs opens URL objects too, and the user's text is not in the path. */
function addressed(value) {
  if (!isAddress(value)) return [];
  try { return [fileURLToPath(new URL(value))]; } catch { return []; }
}

/** One spelling of a path, so C:/a\b, c:\A\b and \\?\C:\a\b compare equal on Windows. */
function canonical(value) {
  const plain = value.replace(LONG_PREFIX, '');
  if (process.platform === 'win32') return nodePath.win32.resolve(plain).toLowerCase();
  return nodePath.posix.resolve(plain);
}

/**
 * path.resolve(folder, userValue) with an absolute userValue opens the user's path and drops the folder, and
 * on Windows it rewrites the slashes ("C:/Windows/win.ini" opens as C:\Windows\win.ini), so the user's text is
 * no longer in the path. An absolute user value that names the very file being opened is the attack.
 */
function chosenWhole(text, suspects) {
  let target;
  try { target = canonical(text); } catch { return null; }
  for (const value of suspects) {
    for (const variant of new Set([value, safeDecode(value), ...addressed(value)])) {
      if (!/^[/\\]|^[A-Za-z]:[/\\]/.test(variant) || !variant.replace(/[/\\~.]/g, '')) continue;
      try {
        const chosen = canonical(variant);
        // a rooted value with no drive (/Users/x) lands on whichever drive the folder is on
        const sameFile = chosen === target || (process.platform === 'win32' && !/^[A-Za-z]:/.test(variant.replace(LONG_PREFIX, ''))
          && chosen.slice(2) === target.slice(2));
        if (sameFile) return { kind: 'path-traversal', location: 'file', detail: 'absolute-path' };
      } catch { /* not a path */ }
    }
  }
  return null;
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
    if (patch(fs, name, guard(1), { callback: !name.startsWith('create') })) done.push(`fs.${name}`);
    if (patch(fs, `${name}Sync`, guard(1))) done.push(`fs.${name}Sync`);
  }
  for (const name of TWO_PATHS) {
    if (patch(fs, name, guard(2), { callback: true })) done.push(`fs.${name}`);
    if (patch(fs, `${name}Sync`, guard(2))) done.push(`fs.${name}Sync`);
  }
  for (const name of PROMISE_ONE) if (patch(fs.promises, name, guard(1), { promise: true })) done.push(`fs.promises.${name}`);
  for (const name of TWO_PATHS) if (patch(fs.promises, name, guard(2), { promise: true })) done.push(`fs.promises.${name}`);
  syncBuiltinESMExports();
  return done;
}

module.exports = { install, check };
