'use strict';
// Command injection: user input that changes the shape of a command the server runs.
// exec/execSync and anything with {shell: true} are judged as shell text; spawn/execFile without a shell
// are judged as argv (an option slipped in, like --upload-pack=...).
const childProcess = require('node:child_process');
const { syncBuiltinESMExports } = require('node:module');
const engine = require('../engine');
const { current } = require('../context');
const stored = require('../stored');
const { patch } = require('./load');
const { values } = require('../arrays');

function checkShell(command) {
  const inputs = current();
  if (!inputs || typeof command !== 'string') return;
  const { finding } = inputs.firstOf(() => engine.checkShell(command, inputs.strings)
    ?? engine.checkShell(engine.lower(command), inputs.forms('shell', command.length)),
    () => stored.secondOrder(inputs, `command ${command}`, (values) => engine.checkShell(command, values))); // a saved name used in a command
  if (finding) inputs.handle(finding);
}

function checkFile(file, args, options) {
  const inputs = current();
  if (!inputs || typeof file !== 'string') return;
  const argv = [file, ...(Array.isArray(args) ? values(args).map(String) : [])];
  if (options && options.shell) {
    checkShell(argv.join(' '));
    return;
  }
  const finding = engine.checkArgv(argv, inputs.strings);
  if (finding) inputs.handle(finding);
}

/** The command text Node passes to the shell: [sh, '-c', cmd] or [cmd.exe, '/d', '/s', '/c', '"cmd"']. */
function shellCommand(args) {
  const last = String(args[args.length - 1] ?? '');
  return process.platform === 'win32' && last.startsWith('"') && last.endsWith('"') ? last.slice(1, -1) : last;
}

const optionsOf = (args) => args.find((a, i) => i > 0 && a && typeof a === 'object' && !Array.isArray(a));

function install() {
  const done = [];
  for (const name of ['exec', 'execSync']) {
    if (patch(childProcess, name, (original) => function guarded(...args) {
      checkShell(args[0]);
      return original.apply(this, args);
    }, { callback: name === 'exec' })) done.push(`child_process.${name}`);
  }
  for (const name of ['spawn', 'spawnSync', 'execFile', 'execFileSync']) {
    if (patch(childProcess, name, (original) => function guarded(...args) {
      checkFile(args[0], Array.isArray(args[1]) ? args[1] : [], optionsOf(args));
      return original.apply(this, args);
    }, { callback: name === 'execFile' })) done.push(`child_process.${name}`);
  }
  // every async child goes through ChildProcess#spawn, even an exec() the app imported before wiqa
  if (patch(childProcess.ChildProcess.prototype, 'spawn', (original) => function guarded(options) {
    if (options && typeof options === 'object' && Array.isArray(options.args)) {
      if (options.shell) checkShell(shellCommand(options.args));
      else checkFile(options.file, options.args.slice(1), null);
    }
    return original.call(this, options);
  })) done.push('ChildProcess.spawn');
  syncBuiltinESMExports(); // `import { exec } from 'node:child_process'` sees the guarded functions too
  return done;
}

module.exports = { install, checkShell, checkFile };
