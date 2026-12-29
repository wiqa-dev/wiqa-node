'use strict';
// Ownership in SQL written by hand (and in Sequelize's bulk update and destroy, which load no records).
//   wiqa.ownedBy('orders', 'owner_id', { sql: true })
// "UPDATE orders SET ... WHERE id = $2" names one order. When that id is one the user sent, the order's owner is
// read first, on the same connection, and the statement runs only if the order is this user's. A statement that
// asks about the owner itself (... AND owner_id = $3) is the app doing the check, and is left alone.
const { harmless } = require('./context');
const { AsyncResource } = require('node:async_hooks');
const engine = require('./engine');
const idor = require('./idor');

const MANY = 1_000;
const MARK = '/* wiqa owner */ ';
const RECORD_KEY = /^(_id|id|uuid|pk|rowid)$/;
const plain = (name) => name.split('.').pop().replace(/^["`[]|["`\]]$/g, '').toLowerCase();
const broken = new WeakSet(); // rules whose lookup failed: reported once, then left out

/** Written like the statement's own column: quoted when it is, or when it has to be. */
function quoted(name, like) {
  const quote = /^["`]/.exec(like)?.[0] || (/^[a-z_][a-z0-9_]*$/.test(name) ? '' : '"');
  return `${quote}${name}${quote}`;
}

function valueOf(written, params) {
  const [token] = written.split('\x1f'); // the type of a CAST around it follows
  const text = token.slice(1);
  if (token[0] === 'p') return Array.isArray(params) ? params[Number(text)] : undefined;
  if (token[0] === 'n') return params && !Array.isArray(params) ? params[text] ?? params[text.slice(1)] : undefined;
  if (text.endsWith("'")) return text.slice(text.indexOf("'") + 1, -1).replaceAll("''", "'");
  return Number.isSafeInteger(Number(text)) ? Number(text) : text;
}

/** What has to be asked before this statement may run: {text, values, judge(rows), next}, or null. */
const plan = harmless('plan', function plan(inputs, sql, params, dialect) {
  if (!idor.tableRules.size || !idor.checked(inputs) || typeof sql !== 'string' || sql.startsWith(MARK)) return null;
  const lower = sql.toLowerCase();
  let first = null;
  for (const [table, rule] of idor.tableRules) {
    if (!lower.includes(table) || broken.has(rule)) continue;
    for (const record of engine.recordsOf(sql, dialect, table)) {
      const asked = question(inputs, rule, table, record, params, dialect);
      if (asked) first = Object.assign(asked, { next: first });
    }
  }
  return first;
});

function question(inputs, rule, table, record, params, dialect) {
  const location = `sql.${table}`;
  const owner = rule.field.toLowerCase();
  if (record.mentioned.includes(owner)) {
    const asked = record.conditions.filter((c) => !c.either && plain(c.column) === owner).flatMap((c) => c.values.map((v) => valueOf(v, params)));
    if (asked.length && !asked.some((v) => inputs.owners.has(String(v))) && idor.isNamed(asked, inputs)) {
      idor.emit(rule, [{ kind: 'idor', location, detail: 'other-owner-filter' }], inputs);
    }
    return null;
  }
  const keys = new Set([rule.key?.toLowerCase(), `${table}_id`, `${table.replace(/s$/, '')}_id`]);
  const naming = record.conditions.filter((c) => RECORD_KEY.test(plain(c.column)) || keys.has(plain(c.column)));
  // a condition every row must meet says it all; without one, each arm of an OR brings its own record
  const sure = naming.find((c) => !c.either);
  const ways = sure ? [sure] : naming;
  if (!ways.length) return null;
  // Sequelize judges the records it loads (afterFind); only what it cannot see is asked about here
  if (rule.model && record.selected.toLowerCase().includes(owner)) return null;
  inputs.judged ||= new Set(); // records already found to be the user's in this request
  const asked = new Map(); // the column as it is compared -> what it is compared to
  for (const { column, cast, values } of ways) {
    const read = cast ? `CAST(${column} AS ${cast})` : column;
    for (const written of values) {
      const [, as = ''] = written.split('\x1f');
      for (const value of [valueOf(written, params)].flat()) {
        const key = JSON.stringify([table, read, as, typeof value, String(value)]);
        if (!idor.isNamed([value], inputs) || inputs.judged.has(key)) continue;
        if (!asked.has(read)) asked.set(read, []);
        asked.get(read).push({ value, as, key });
      }
    }
  }
  const named = [...asked.values()].flat();
  if (!named.length) return null;
  const values = named.map(({ value }) => value);
  // servers take tens of thousands of parameters at most: whole numbers in a long list are written out
  const inline = values.length > MANY && values.every(Number.isSafeInteger);
  let sent = 0;
  const mark = ({ value, as }) => {
    sent += 1;
    const one = inline ? value : dialect === 'postgresql' ? `$${sent}` : '?';
    return as ? `CAST(${one} AS ${as})` : one;
  };
  const where = [...asked].map(([read, some]) => `${read} IN (${some.map(mark).join(', ')})`).join(' OR ');
  const wanted = rule.sharedIf ? '*' : `${quoted(rule.field, ways[0].column)} AS wiqa_owner`;
  return {
    text: `${MARK}SELECT ${wanted} FROM ${record.table} WHERE ${where}`,
    values: inline ? [] : values,
    judge(rows) {
      for (const row of rows || []) {
        const value = Array.isArray(row) ? row[0] : row.wiqa_owner ?? row[rule.field];
        idor.emit(rule, idor.checkRecord(rule, value, row, true, inputs, location), inputs);
      }
      for (const { key } of named) inputs.judged.add(key);
    },
    // A database that says the column does not exist turns the rule off (asking again would only break the app's
    // transaction). After anything else (a timeout, a lost connection) nobody knows whose record it is: in block mode
    // the statement does not run, and the app gets the database's error as its own.
    failed(error) {
      if (String(error.message).toLowerCase().includes(owner)) {
        broken.add(rule);
        process.emitWarning(`wiqa: ${table} has no column ${rule.field} (${error.message}), so ownedBy('${table}', '${rule.field}') is off for SQL`);
      } else if (inputs.mode === 'block' && !rule.monitor && !inputs.eased?.has('idor')) {
        throw error;
      } else {
        process.emitWarning(`wiqa: the owner of ${table} could not be read (${error.message}), so this statement ran unchecked`);
      }
    },
  };
}

/** A driver that answers at once. ask(text, values) -> rows. Throws when the record is someone else's. */
function judgeNow(asked, ask) {
  for (; asked; asked = asked.next) {
    let rows;
    try { rows = ask(asked.text, asked.values); } catch (error) { asked.failed(error); continue; /* or thrown on */ }
    asked.judge(rows);
  }
}

const rowsOf = (result) => (Array.isArray(result?.rows) ? result.rows : result);

// connection -> what it was sent while a statement on it waits for its answer. A connection runs what it is sent in
// order (BEGIN, UPDATE, COMMIT sent together), so whatever comes behind that statement waits its turn too.
const lines = new WeakMap();

/** start(done) sends one call and returns true, or returns nothing and calls done() once it has sent it. */
function inTurn(connection, start) {
  const line = lines.get(connection);
  if (line) { line.push(start); return; }
  const mine = [start];
  lines.set(connection, mine);
  const advance = () => {
    while (mine.length) if (mine.shift()(advance) !== true) return;
    lines.delete(connection);
  };
  advance();
}

const isWaiting = (connection) => lines.has(connection);

/**
 * pg, mysql2, sqlite3: asks first (when there is something to ask), then runs the call, for both callbacks and
 * promises. A callback call then returns the connection, since the driver's own query object does not exist yet.
 * pool: its calls have no order between them, so none waits for another. connection: where a prepared statement runs.
 */
function runAfter(asked, self, args, run, ask = run, pool = false, connection = self) {
  const callback = typeof args[args.length - 1] === 'function' ? args[args.length - 1] : null;
  const queue = pool ? (_self, start) => start(() => {}) : inTurn;
  if (callback) {
    // a driver that refuses a call at once (wrong arguments) tells the caller, who has long gone on, by the callback;
    // an error of the callback itself is the app's own
    let answered = false;
    const answer = function answer(...given) { answered = true; return callback.apply(this, given); };
    const send = () => {
      try { run.apply(self, [...args.slice(0, -1), answer]); } catch (error) { if (answered) throw error; answer.call(self, error); }
    };
    queue(connection, AsyncResource.bind((done) => {
      if (!asked) { try { send(); } catch (error) { process.nextTick(() => { throw error; }); } return true; }
      const questionOf = (one) => ask.call(self, one.text, one.values, AsyncResource.bind((error, result) => {
        let refusal;
        try { if (error) one.failed(error); else harmless('judge', one.judge).call(one, rowsOf(result)); } catch (thrown) { refusal = thrown; }
        if (!refusal && one.next) return questionOf(one.next);
        try { if (refusal) callback.call(self, refusal); else send(); } finally { done(); }
      }));
      questionOf(asked);
      return false;
    }));
    return self;
  }
  return new Promise((resolve, reject) => {
    const send = () => { try { resolve(run.apply(self, args)); } catch (error) { reject(error); } };
    queue(connection, AsyncResource.bind((done) => {
      if (!asked) { send(); return true; }
      const questionOf = (one) => ask.call(self, one.text, one.values)
        .then((result) => one.judge(rowsOf(result)), (error) => one.failed(error)).then(() => one.next && questionOf(one.next));
      questionOf(asked).then(send, reject).then(done);
      return false;
    }));
  });
}

/**
 * mysql2 without a callback: db.query(sql).on('result', ...). The app gets the driver's own command object at once, and the
 * driver gets it when the owner is known. A refusal is an 'error' event, as an error of the server's would be.
 */
function runEvents(asked, connection, args, run, ask = run) {
  const held = [];
  const later = Object.create(connection);
  later.addCommand = (command) => { held.push(command); return command; };
  const command = run.apply(later, args);
  const send = () => {
    delete later.addCommand;
    for (const one of held) connection.addCommand(one);
  };
  inTurn(connection, AsyncResource.bind((done) => {
    if (!asked) { send(); return true; }
    const questionOf = (one) => ask.call(connection, one.text, one.values, AsyncResource.bind((error, rows) => {
      let refusal;
      try { if (error) one.failed(error); else harmless('judge', one.judge).call(one, rows); } catch (thrown) { refusal = thrown; }
      if (!refusal && one.next) return questionOf(one.next);
      try {
        if (!refusal) send();
        else try { command.emit('error', refusal); } finally { command.emit('end'); }
      } finally { done(); }
    }));
    questionOf(asked);
    return false;
  }));
  return command;
}

module.exports = { plan, judgeNow, runAfter, runEvents, isWaiting };
