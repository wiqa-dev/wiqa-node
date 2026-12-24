'use strict';
// Prisma. SQL injection and mass assignment are judged in the driver under it (pg, mysql2,
// better-sqlite3...), with nothing to add. Two things can only be seen in Prisma's own arguments, so the
// app wraps its client once:   const prisma = wiqa.prisma(new PrismaClient({ adapter }))
//   * an operator the user sent as a value: {"token": {"not": null}} in where: { token: req.body.token }
//   * ownership: wiqa.ownedBy('Order', 'ownerId') with the Prisma model's name.
// Without a driver adapter (MongoDB, or Prisma's own query engine) no driver is there to hook, so the raw
// statements and the data written are judged here as well.
const { isDeepStrictEqual } = require('node:util');
const { current, isPlainObject } = require('./context');
const idor = require('./idor');
const mass = require('./mass');
const mongo = require('./guards/mongo');
const sql = require('./guards/sql');
const { values: occupied } = require('./arrays');

const MAX_DEPTH = 256;
// {equals: x} is what a plain value means, so it is left out
const OPERATORS = new Set(['not', 'in', 'notIn', 'lt', 'lte', 'gt', 'gte', 'contains', 'startsWith', 'endsWith',
  'search', 'has', 'hasSome', 'hasEvery', 'isEmpty', 'isSet', 'is', 'isNot', 'some', 'every', 'none', 'AND', 'OR', 'NOT',
  'path', 'string_contains', 'string_starts_with', 'string_ends_with', 'array_contains', 'array_starts_with', 'array_ends_with']);
// Prisma operation -> the MongoDB method with the same meaning, which is how idor.js names them
const METHODS = {
  findUnique: 'findOne', findUniqueOrThrow: 'findOne', findFirst: 'findOne', findFirstOrThrow: 'findOne', findMany: 'find',
  update: 'updateOne', upsert: 'updateOne', delete: 'deleteOne',
  updateMany: 'updateMany', updateManyAndReturn: 'updateMany', deleteMany: 'deleteMany',
};
const BY_UNIQUE_KEY = new Set(['update', 'upsert', 'delete', 'findUnique', 'findUniqueOrThrow']);

/** Did the request hold this very object? */
function sent(node, root, depth = 0) {
  if (root === null || typeof root !== 'object' || depth > MAX_DEPTH) return false;
  if (root === node || (isPlainObject(root) && isDeepStrictEqual({ ...root }, { ...node }))) return true;
  return Object.values(root).some((child) => sent(node, child, depth + 1));
}

/** The first operator in a where that came from the request as an object, or null. */
function sentOperator(where, roots, depth = 0) {
  if (where === null || typeof where !== 'object' || depth > MAX_DEPTH) return null;
  if (isPlainObject(where)) {
    const operator = Object.keys(where).find((key) => OPERATORS.has(key));
    if (operator && roots.some((root) => sent(where, root))) return operator;
  }
  for (const child of Object.values(where)) {
    const found = sentOperator(child, roots, depth + 1);
    if (found) return found;
  }
  return null;
}

const GROUPS = { AND: '$and', OR: '$or' };

/** A Prisma where in the filter shape idor.js reads. A compound key ({id_ownerId: {id, ownerId}}) is opened. */
function toFilter(where) {
  if (!isPlainObject(where)) return {};
  const filter = {};
  for (const [key, value] of Object.entries(where)) {
    if (GROUPS[key]) filter[GROUPS[key]] = (Array.isArray(value) ? occupied(value) : [value]).map(toFilter);
    else if (!isPlainObject(value) || value instanceof Date) filter[key] = value;
    else if ('equals' in value) filter[key] = value.equals;
    else if ('in' in value) filter[key] = { $in: value.in };
    else if (!Object.keys(value).some((k) => OPERATORS.has(k))) Object.assign(filter, toFilter(value));
  }
  return filter;
}

const delegateName = (model) => model[0].toLowerCase() + model.slice(1);

/** The records a where names, read with the app's own client, inside its transaction when there is one. */
function lookup(client, transaction, model, operation, where, plan) {
  const inTransaction = transaction?.kind === 'itx' && typeof client._createItxClient === 'function';
  const delegate = (inTransaction ? client._createItxClient(transaction) : client)[delegateName(model)];
  const select = plan.rule.sharedIf ? undefined
    : Object.fromEntries([plan.rule.field, ...plan.keys].map((key) => [key, true]));
  if (BY_UNIQUE_KEY.has(operation)) return delegate.findUnique({ where, select }).then((record) => [record]);
  return delegate.findMany({ where, select, ...(plan.many ? {} : { take: 1 }) });
}

const DIALECTS = { mysql: 'mysql', sqlite: 'sqlite' };
const RAW_MONGO = new Set(['findRaw', 'aggregateRaw', '$runCommandRaw']);
const RAW_SQL = new Set(['$queryRawUnsafe', '$executeRawUnsafe', '$queryRaw', '$executeRaw']);

/** What the driver's hooks would have seen. */
function judgeWithoutDriver(client, inputs, model, operation, args) {
  if (client._engineConfig?.adapter) return;
  const location = `prisma.${model ? `${model}.` : ''}${operation}`;
  if (RAW_MONGO.has(operation)) {
    for (const finding of mongo.check(args, inputs, location)) inputs.handle(finding);
  } else if (RAW_SQL.has(operation)) {
    const [text, ...values] = Array.isArray(args) ? occupied(args) : [args?.sql ?? args?.text ?? (args?.strings && occupied(args.strings).join('?')), ...occupied(args?.values || [])];
    sql.check(text, DIALECTS[client._engineConfig?.activeProvider] || 'postgresql', values);
  } else {
    for (const data of [args?.data, args?.create, args?.update].flatMap((v) => Array.isArray(v) ? occupied(v) : [v])) {
      if (isPlainObject(data)) mass.raise(inputs, mass.checkDocument(inputs, data, location));
    }
  }
}

/** Wrap a PrismaClient. Returns a client with the same methods; outside a request it changes nothing. */
function prisma(client) {
  if (!client || typeof client.$extends !== 'function') throw new TypeError('wiqa.prisma: pass a PrismaClient');
  const guarded = async ({ model, operation, args, query, __internalParams: internal }) => {
    const inputs = current();
    if (!inputs) return query(args);
    const where = args?.where;
    judgeWithoutDriver(client, inputs, model, operation, args);
    const operator = sentOperator(where, inputs.roots);
    if (operator) inputs.handle({ kind: 'nosql-injection', location: `prisma.${model}.${operation}`, detail: operator });
    const method = METHODS[operation];
    const plan = method && idor.mongoBefore({ collectionName: model }, method, toFilter(where), `prisma.${model}.${operation}`);
    if (!plan) return query(args);
    const judgeStored = async () => {
      for (const record of await lookup(client, internal?.transaction, model, operation, where, plan)) idor.mongoCheckDoc(plan, record);
    };
    if (plan.lookup) { await judgeStored(); return query(args); }
    const result = await query(args);
    const records = (Array.isArray(result) ? occupied(result) : [result]).filter(Boolean);
    if (records.some((record) => idor.ownerHidden(plan, record))) await judgeStored();
    else for (const record of records) idor.mongoCheckDoc(plan, record);
    return result;
  };
  return client.$extends({ name: 'wiqa', query: { $allOperations: guarded } });
}

module.exports = { prisma, sentOperator, toFilter };
