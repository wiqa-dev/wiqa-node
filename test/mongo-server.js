'use strict';
// A tiny MongoDB server for the tests: enough of the wire protocol (OP_MSG) for the real driver to run
// find, getMore, update and delete against documents kept in memory. No mongod is needed.
//   node test/mongo-server.js 27099   runs it alone, so wiqa-python's tests can use it too
const net = require('node:net');
const { BSON } = require('mongodb');

const OP_MSG = 2013;
const OP_QUERY = 2004;
const OP_REPLY = 1;
const same = (a, b) => String(a) === String(b);

/** Equality, $eq, $in, $and, $or. Anything else is refused, so a test cannot pass by accident. */
function matches(doc, filter = {}) {
  return Object.entries(filter).every(([key, want]) => {
    if (key === '$and') return want.every((f) => matches(doc, f));
    if (key === '$or') return want.some((f) => matches(doc, f));
    if (key.startsWith('$')) throw new Error(`test server: unsupported ${key}`);
    if (want && typeof want === 'object' && !want._bsontype) {
      if ('$in' in want) return want.$in.some((v) => same(v, doc[key]));
      if ('$eq' in want) return same(want.$eq, doc[key]);
      throw new Error(`test server: unsupported ${JSON.stringify(want)}`);
    }
    return same(want, doc[key]);
  });
}

function project(doc, projection) {
  const keys = Object.entries(projection || {}).filter(([k]) => k !== '_id');
  if (!keys.length) return doc;
  const including = keys.some(([, on]) => on);
  return Object.fromEntries(Object.entries(doc).filter(([k]) => (including
    ? (k === '_id' && projection._id !== 0) || projection[k] : projection[k] === undefined || projection[k])));
}

async function mongoServer(collections, port = 0) {
  const cursors = new Map();
  let nextCursor = 1;
  const commands = [];
  const hello = () => ({
    ok: 1, helloOk: true, isWritablePrimary: true, ismaster: true, maxBsonObjectSize: 16777216, maxMessageSizeBytes: 48000000,
    maxWriteBatchSize: 100000, minWireVersion: 0, maxWireVersion: 25, readOnly: false,
  });
  const run = (body) => {
    const name = Object.keys(body)[0];
    if (/^(hello|ismaster|isMaster)$/.test(name)) return hello();
    const docs = collections[body[name]] || [];
    if (name === 'find') {
      commands.push(['find', body[name]]);
      const found = docs.filter((d) => matches(d, body.filter)).map((d) => project(d, body.projection)).slice(0, body.limit || undefined);
      const size = body.batchSize ?? 101;
      const first = found.splice(0, size);
      const id = found.length && !body.singleBatch ? nextCursor++ : 0;
      if (id) cursors.set(id, found);
      return { ok: 1, cursor: { id: BSON.Long.fromNumber(id), ns: `${body.$db}.${body.find}`, firstBatch: first } };
    }
    if (name === 'getMore') {
      const left = cursors.get(Number(body.getMore)) || [];
      const batch = left.splice(0, body.batchSize || 101);
      return { ok: 1, cursor: { id: BSON.Long.fromNumber(left.length ? Number(body.getMore) : 0), ns: `${body.$db}.${body.collection}`, nextBatch: batch } };
    }
    if (name === 'aggregate') {
      commands.push(['aggregate', body.aggregate]);
      const found = body.pipeline.reduce((list, stage) => {
        if (stage.$match) return list.filter((d) => matches(d, stage.$match));
        if (stage.$group) return [{ _id: null, n: list.length }];
        if (stage.$limit) return list.slice(0, stage.$limit);
        throw new Error(`test server: unsupported stage ${JSON.stringify(stage)}`);
      }, docs);
      return { ok: 1, cursor: { id: BSON.Long.fromNumber(0), ns: `${body.$db}.${body.aggregate}`, firstBatch: found } };
    }
    if (name === 'delete' || name === 'update') {
      commands.push([name, body[name]]);
      let n = 0;
      for (const op of body[name === 'delete' ? 'deletes' : 'updates']) {
        const hit = docs.filter((d) => matches(d, op.q)).slice(0, op.limit || undefined);
        n += hit.length;
        for (const doc of hit) {
          if (name === 'delete') docs.splice(docs.indexOf(doc), 1);
          else Object.assign(doc, op.u.$set);
        }
      }
      return { ok: 1, n, nModified: n };
    }
    return { ok: 1 };
  };
  const answer = (doc, requestId, op) => {
    const bson = BSON.serialize(doc);
    const head = op === OP_MSG ? Buffer.alloc(21) : Buffer.alloc(36);
    head.writeInt32LE(head.length + bson.length, 0);
    head.writeInt32LE(requestId, 8);
    head.writeInt32LE(op === OP_MSG ? OP_MSG : OP_REPLY, 12);
    if (op !== OP_MSG) head.writeInt32LE(1, 32);
    return Buffer.concat([head, bson]);
  };
  const read = (message) => {
    const op = message.readInt32LE(12);
    if (op === OP_QUERY) return [op, hello()];
    const flags = message.readUInt32LE(16);
    const end = message.length - (flags & 1 ? 4 : 0);
    let body = {};
    const lists = {};
    let at = 20;
    while (at < end) {
      const kind = message[at]; at += 1;
      const size = message.readInt32LE(at);
      if (kind === 0) body = BSON.deserialize(message.subarray(at, at + size));
      else {
        const nameEnd = message.indexOf(0, at + 4);
        const name = message.toString('utf8', at + 4, nameEnd);
        lists[name] = [];
        for (let p = nameEnd + 1; p < at + size; p += message.readInt32LE(p)) {
          lists[name].push(BSON.deserialize(message.subarray(p, p + message.readInt32LE(p))));
        }
      }
      at += size;
    }
    try { return [op, run({ ...body, ...lists })]; } catch (error) { return [op, { ok: 0, errmsg: error.message, code: 1 }]; }
  };
  const server = net.createServer((socket) => {
    let buffer = Buffer.alloc(0);
    socket.on('error', () => {});
    socket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      while (buffer.length >= 4 && buffer.length >= buffer.readInt32LE(0)) {
        const message = buffer.subarray(0, buffer.readInt32LE(0));
        buffer = buffer.subarray(message.length);
        const [op, doc] = read(message);
        socket.write(answer(doc, message.readInt32LE(4), op));
      }
    });
  });
  await new Promise((resolve) => server.listen(port, '127.0.0.1', resolve));
  return { url: `mongodb://127.0.0.1:${server.address().port}/?directConnection=true`, commands, close: () => new Promise((r) => { server.close(r); }) };
}

/** Orders 2001..2003 belong to sara, 1001..1003 to ali. */
const orders = () => [1001, 1002, 1003, 2001, 2002, 2003].map((n) => ({
  _id: n, ownerId: n < 2000 ? 'ali' : 'sara', owner_id: n < 2000 ? 'ali' : 'sara', customerId: 7, customer_id: 7, total: n,
}));

module.exports = { mongoServer, orders };
if (require.main === module) {
  mongoServer({ orders: orders() }, Number(process.argv[2])).then((s) => console.log(s.url));
}
