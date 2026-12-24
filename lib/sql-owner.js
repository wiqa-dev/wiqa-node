'use strict';
// Ownership in SQL written by hand (and in Sequelize's bulk update and destroy, which load no records).
//   wiqa.ownedBy('orders', 'owner_id', { sql: true })
// "UPDATE orders SET ... WHERE id = $2" names one order. When that id is one the user sent, the order's owner is
// read first, on the same connection, and the statement runs only if the order is this user's. A statement that
// asks about the owner itself (... AND owner_id = $3) is the app doing the check, and is left alone.
const { AsyncResource } = require('node:async_hooks');
const engine = require('./engine');
const idor = require('./idor');

const MARK = '/* wiqa owner */ ';
const RECORD_KEY = /^(_id|id|uuid|pk)$/;
const plain = (name) => name.split('.').pop().replace(/^["`[]|["`\]]$/g, '').toLowerCase();
const broken = new WeakSet(); // rules whose lookup failed: reported once, then left out

/** Written like the statement's own column: quoted when it is, or when it has to be. */
function quoted(name, like) {
  const quote = /^["`]/.exec(like)?.[0] || (/^[a-z_][a-z0-9_]*$/.test(name) ? '' : '"');
  return `${quote}${name}${quote}`;
}

function valueOf(token, params) {
  const text = token.slice(1);
  if (token[0] === 'p') return Array.isArray(params) ? params[Number(text)] : undefined;
  if (token[0] === 'n') return params && !Array.isArray(params) ? params[text] ?? params[text.slice(1)] : undefined;
  if (text.endsWith("'")) return text.slice(text.indexOf("'") + 1, -1).replaceAll("''", "'");
  return Number.isSafeInteger(Number(text)) ? Number(text) : text;
}

/** What has to be asked before this statement may run: {text, values, judge(rows)}, or null. */
function plan(inputs, sql, params, dialect) {
  if (!idor.tableRules.size || !idor.checked(inputs) || typeof sql !== 'string' || sql.startsWith(MARK)) return null;
  const lower = sql.toLowerCase();
  if (![...idor.tableRules.keys()].some((table) => lower.includes(table))) return null;
  const record = engine.recordOf(sql, dialect);
  const table = record && plain(record.table);
  const rule = record && idor.tableRules.get(table);
  if (!rule || broken.has(rule)) return null;
  const location = `sql.${table}`;
  const owner = rule.field.toLowerCase();
  if (record.mentioned.includes(owner)) {
    const asked = record.conditions.filter((c) => plain(c.column) === owner).flatMap((c) => c.values.map((v) => valueOf(v, params)));
    if (asked.length && !asked.some((v) => inputs.owners.has(String(v))) && idor.isNamed(asked, inputs)) {
      idor.emit(rule, [{ kind: 'idor', location, detail: 'other-owner-filter' }], inputs);
    }
    return null;
  }
  const keys = new Set([rule.key?.toLowerCase(), `${table}_id`, `${table.replace(/s$/, '')}_id`]);
  const named = record.conditions.find((c) => RECORD_KEY.test(plain(c.column)) || keys.has(plain(c.column)));
  if (!named) return null;
  // Sequelize judges the records it loads (afterFind); only what it cannot see is asked about here
  if (rule.model && record.selected.toLowerCase().includes(owner)) return null;
  inputs.judged ||= new Set(); // records already found to be the user's in this request
  const values = named.values.flatMap((v) => valueOf(v, params))
    .filter((v) => idor.isNamed([v], inputs) && !inputs.judged.has(`${table}|${v}`));
  if (!values.length) return null;
  const marks = values.map((_, i) => (dialect === 'postgresql' ? `$${i + 1}` : '?')).join(', ');
  const wanted = rule.sharedIf ? '*' : `${quoted(rule.field, named.column)} AS wiqa_owner`;
  return {
    text: `${MARK}SELECT ${wanted} FROM ${record.table} WHERE ${named.column} IN (${marks})`,
    values,
    judge(rows) {
      for (const row of rows || []) {
        const value = Array.isArray(row) ? row[0] : row.wiqa_owner ?? row[rule.field];
        idor.emit(rule, idor.checkRecord(rule, value, row, true, inputs, location), inputs);
      }
      for (const v of values) inputs.judged.add(`${table}|${v}`);
    },
    failed(error) {
      broken.add(rule);
      process.emitWarning(`wiqa: the owner of ${record.table} could not be read (${error.message}), so ownedBy('${table}', '${rule.field}') is off for SQL`);
    },
  };
}

/** A driver that answers at once. ask(text, values) -> rows. Throws when the record is someone else's. */
function judgeNow(asked, ask) {
  if (!asked) return;
  let rows;
  try { rows = ask(asked.text, asked.values); } catch (error) { asked.failed(error); return; }
  asked.judge(rows);
}

const rowsOf = (result) => (Array.isArray(result?.rows) ? result.rows : result);

/** pg, mysql2, sqlite3: asks first, then runs the call, for both callbacks and promises. */
function runAfter(asked, self, args, run, ask = run) {
  const callback = typeof args[args.length - 1] === 'function' ? args[args.length - 1] : null;
  if (callback) {
    const then = AsyncResource.bind((error, result) => {
      if (error) asked.failed(error);
      else {
        try { asked.judge(rowsOf(result)); } catch (refusal) { callback.call(self, refusal); return; }
      }
      run.apply(self, args);
    });
    ask.call(self, asked.text, asked.values, then);
    return self;
  }
  return ask.call(self, asked.text, asked.values).then((result) => { asked.judge(rowsOf(result)); }, (error) => { asked.failed(error); })
    .then(() => run.apply(self, args));
}

module.exports = { plan, judgeNow, runAfter };
