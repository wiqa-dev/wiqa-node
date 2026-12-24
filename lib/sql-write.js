'use strict';
// What an INSERT or UPDATE writes, column by column. A user's text may be inside the statement, so it is read in one
// pass: every pattern below that opens something also takes what never closes, and none goes back over the text.

const COMMON = String.raw`|/\*[^]*?(?:\*/|$)|\w+|\s+|[^\w\s]`;
const STANDARD = new RegExp(String.raw`'[^']*(?:''[^']*)*(?:'|$)|"[^"]*(?:"|$)|` + '`[^`]*(?:`|$)'
  + String.raw`|--[^\n]*` + COMMON, 'g');
// MySQL: a backslash escapes inside a string, # opens a comment, and -- does only before a blank
const MYSQL = new RegExp(String.raw`'[^'\\]*(?:(?:\\[^]?|'')[^'\\]*)*(?:'|$)|"[^"\\]*(?:(?:\\[^]?|"")[^"\\]*)*(?:"|$)|`
  + '`[^`]*(?:`|$)' + String.raw`|--(?=\s|$)[^\n]*|#[^\n]*` + COMMON, 'g');
const TWO_READINGS = /[\\#]|--/; // only these make the two differ

const INSERT = /^\s*(?:insert|replace)\s+(?:or\s+\w+\s+)?into\s+[^\s(][^(]*\(([^)]*)\)\s*values\s*\(/i;
const UPDATE = /^\s*update\s+\S+\s+set\s/i;
const VALUE = /^[:@$]?[^\s:]+/;
const END_OF_SET = new Set(['where', 'returning']);

const unquote = (name) => name.trim().replace(/^[`"[]|[`"\]]$/g, '').split('.').pop();

function withoutComments(sql, mysql) {
  if (!/--|\/\*|#/.test(sql)) return sql;
  const isComment = (token) => token.startsWith('--') || token.startsWith('/*') || (mysql && token.startsWith('#'));
  return Array.from(sql.matchAll(mysql ? MYSQL : STANDARD), ([token]) => (isComment(token) ? ' ' : token)).join('');
}

/** The comma-separated parts of a VALUES list or a SET clause: [{ text, marks }], marks counting the ? in it. */
function parts(clause, mysql) {
  const out = [];
  let [text, marks, depth] = [[], 0, 0];
  const named = () => /^[:@$.]$/.test(text.at(-1) ?? ''); // :where is a parameter, x.where a column
  const close = () => { out.push({ text: text.join('').trim(), marks }); [text, marks] = [[], 0]; };
  for (const [token] of clause.matchAll(mysql ? MYSQL : STANDARD)) {
    if (depth === 0 && (token === ')' || (END_OF_SET.has(token.toLowerCase()) && !named()))) break;
    if (depth === 0 && token === ',') { close(); continue; }
    if (token === '(') depth += 1;
    else if (token === ')') depth -= 1;
    else if (token === '?') marks += 1;
    text.push(token);
  }
  close();
  return out;
}

/** 'O''Brien' -> O'Brien; anything else as it is. */
function literal(item, mysql) {
  if (item.length < 2 || !`'"`.includes(item[0]) || item.at(-1) !== item[0]) return item;
  const text = item.slice(1, -1).replaceAll(item[0] + item[0], item[0]);
  return mysql ? text.replace(/\\([^])/g, '$1') : text;
}

/** A value starts with a quoted text ('x', E'x', N'x') or a word, a number or a parameter. */
function firstItem(written, mysql) {
  const text = written.replace(/^[en](?=')/i, '');
  if (`'"`.includes(text[0] ?? ' ')) return text.matchAll(mysql ? MYSQL : STANDARD).next().value[0];
  return VALUE.exec(text)?.[0] ?? '';
}

/**
 * [[column, value]] an INSERT or UPDATE writes, each value read from the bound parameters ($1, ?,
 * :name) or from the literal in the text. INSERT INTO t (a, b) VALUES ($1, 'x') / UPDATE t SET a = ?, b = 'x'
 */
function columnValues(sql, params, mysql = false) {
  const text = withoutComments(String(sql), mysql);
  const list = Array.isArray(params) ? params : [];
  const named = params && typeof params === 'object' && !Array.isArray(params) ? params : {};
  let next = 0;
  const valueOf = ({ text: written, marks }) => {
    const at = next;
    next += marks;
    const item = firstItem(written, mysql);
    if (/^\$\d+$/.test(item)) return list[Number(item.slice(1)) - 1];
    if (item === '?') return list[at];
    if (/^[:@$][A-Za-z_]\w*$/.test(item)) return named[item.slice(1)] ?? named[item];
    return literal(item, mysql);
  };
  const insert = INSERT.exec(text);
  if (insert) {
    const values = parts(text.slice(insert[0].length), mysql).map(valueOf);
    return insert[1].split(',').map((c, i) => [unquote(c), values[i]]);
  }
  const update = UPDATE.exec(text);
  if (!update) return [];
  return parts(text.slice(update[0].length), mysql).map(({ text: written, marks }) => {
    const equals = written.indexOf('=');
    return [unquote(written.slice(0, Math.max(equals, 0))), valueOf({ text: written.slice(equals + 1).trim(), marks })];
  });
}

/** The same, for a caller that does not know which database reads the statement: both readings when they may differ. */
function writtenColumns(sql, params) {
  const standard = columnValues(sql, params);
  return TWO_READINGS.test(sql) ? [...standard, ...columnValues(sql, params, true)] : standard;
}

module.exports = { columnValues, writtenColumns };
