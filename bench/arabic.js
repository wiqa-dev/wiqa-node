'use strict';
// node bench/arabic.js <file with one text per line>...
// Ordinary texts in an app written well: sent as JSON, query and form, then saved, searched for, put in a command, a file
// name, an address and an upload. The same uses as bench/arabic_false_positives.py in wiqa-python. None may be stopped.
const fs = require('node:fs');
const { Engine } = require('../lib/core');
const { run, WiqaBlocked } = require('../lib/context');
const command = require('../lib/guards/command');
const files = require('../lib/guards/path');
const mongo = require('../lib/guards/mongo');
const sql = require('../lib/guards/sql');
const ssrf = require('../lib/guards/ssrf');
const upload = require('../lib/upload');

const SHOWN = 20;
const PUBLIC_ADDRESS = '93.184.215.14';
const quiet = { warn() {}, error() {}, info() {}, log() {} };
const engine = new Engine({ mode: 'block', logger: quiet });
const peer = '127.0.0.1';
const headers = { host: 'localhost', 'content-type': 'application/json' };
const formHeaders = { ...headers, 'content-type': 'application/x-www-form-urlencoded' };

const requests = (text) => [
  ['json', { path: '/note', method: 'POST', peer, headers, queryPairs: [], query: {}, body: { name: text } }],
  ['query', { path: '/search', method: 'GET', peer, headers, queryPairs: [['q', text]], query: { q: text } }],
  ['form', { path: '/comment', method: 'POST', peer, headers: formHeaders, queryPairs: [], query: {}, body: { comment: text }, formPairs: [['comment', text]] }],
];

const escapeRegex = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const refuse = (inputs, finding) => { if (finding) inputs.handle(finding); };

function escaped(text, dialect) {
  const doubled = text.replaceAll("'", "''");
  return dialect === 'mysql' ? doubled.replaceAll('\\', '\\\\') : doubled;
}

/** The command as a careful app writes it, or null: cmd.exe has no safe quoting for " and %. */
function shellCommand(text) {
  if (process.platform !== 'win32') return `convert '${text.replaceAll("'", "'\\''")}' out.png`;
  return /["%]/.test(text) ? null : `convert "${text}" out.png`;
}

/** What the app does with the text, each as [name, action]. An action throws when it is refused. */
function* uses(text, inputs) {
  for (const spec of [{ name: text }, { name: { $regex: escapeRegex(text) } }]) {
    yield ['mongo', () => refuse(inputs, mongo.check(spec, inputs, 'items.find')[0])];
  }
  for (const dialect of ['sqlite', 'postgresql', 'mysql']) {
    const value = escaped(text, dialect);
    yield ['sql', () => sql.check('SELECT * FROM items WHERE name = ?', dialect)];
    yield ['sql', () => sql.check(`SELECT * FROM items WHERE name = '${value}'`, dialect)];
    yield ['sql', () => sql.check(`SELECT * FROM items WHERE name LIKE '%${value}%'`, dialect)];
  }
  const shell = shellCommand(text);
  if (shell) yield ['command', () => command.checkShell(shell)];
  yield ['command', () => command.checkFile('convert', ['--', text, 'out.png'], {})];
  const name = text.replace(/[\\/]/g, '_');
  yield ['path', () => files.check(`uploads/${name}.txt`)];
  yield ['ssrf', () => ssrf.check(text, [PUBLIC_ADDRESS], inputs, false, 443)];
  for (const [filename, content] of [[`${name}.txt`, text], ['caption.jpg', text], ['logo.svg', `<svg><title>${text}</title></svg>`]]) {
    yield ['upload', () => refuse(inputs, upload.checkUpload({ field: 'file', filename, contentType: '', head: Buffer.from(content) }))];
  }
}

/** Sends one text everywhere; returns how many checks ran and where it was stopped. */
function trial(text, using = uses) {
  const stops = [];
  let checks = 0;
  for (const [door, facts] of requests(text)) {
    checks += 1;
    const visit = engine.begin(facts);
    if (visit.response) { stops.push(door); continue; }
    if (!visit.inputs) throw new Error(`${door}: the request was not watched`);
    if (door === 'json') run(visit.inputs, () => {
      for (const [where, use] of using(text, visit.inputs)) {
        checks += 1;
        try { use(); } catch (error) {
          if (!(error instanceof WiqaBlocked)) throw error;
          stops.push(where);
        }
      }
    });
    visit.finish(200);
  }
  return { checks, stops };
}

/** The same road must stop a real attack, or a count of 0 says nothing. */
function provesItself() {
  const text = "أحمد' or 1=1 -- ";
  const { stops } = trial(text, () => [['sql', () => sql.check(`SELECT * FROM items WHERE name = '${text}'`, 'sqlite')]]);
  if (stops.join() !== 'sql') throw new Error(`the control attack was not stopped at the statement: ${stops}`);
}

function main(paths) {
  const lines = paths.flatMap((file) => fs.readFileSync(file, 'utf8').split(/\r?\n/));
  const texts = new Set(lines.map((line) => line.trim()).filter((line) => line && !line.startsWith('#')));
  if (!texts.size) throw new Error('give at least one file with one text per line');
  provesItself();
  const start = process.hrtime.bigint();
  let stopped = 0;
  let checks = 0;
  for (const text of texts) {
    const result = trial(text);
    checks += result.checks;
    if (!result.stops.length) continue;
    stopped += 1;
    if (stopped <= SHOWN) console.log(`${[...new Set(result.stops)]}: ${text.slice(0, 160)}`);
  }
  const seconds = Number(process.hrtime.bigint() - start) / 1e9;
  console.log(`${texts.size} texts, ${checks} checks, ${stopped} texts stopped, ${seconds.toFixed(1)} s`);
  process.exitCode = stopped ? 1 : 0;
}

main(process.argv.slice(2));
