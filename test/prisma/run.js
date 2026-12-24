'use strict';
// Prisma with its own query engine (no driver adapter, so no driver Wiqa could hook), on MongoDB and on SQLite. Prisma 6 is the
// last one that has it. Not part of npm test: it installs Prisma in a temp folder and needs a MongoDB replica set.
//   WIQA_PRISMA_MONGO=mongodb://127.0.0.1:27018/wiqa_prisma?directConnection=true node test/prisma/run.js
const { execSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createRequire } = require('node:module');
const assert = require('node:assert/strict');
const wiqa = require('../..');
const { collect, run } = require('../../lib/context');

const work = process.env.WIQA_PRISMA || path.join(os.tmpdir(), 'wiqa-prisma');
const MONGO = process.env.WIQA_PRISMA_MONGO || 'mongodb://127.0.0.1:27018/wiqa_prisma?directConnection=true';
const DATABASES = {
  mongodb: { url: MONGO, id: '@id @map("_id")' },
  sqlite: { url: 'file:./wiqa.db', id: '@id' },
};

const schema = (provider, { url, id }) => `
generator client {
  provider = "prisma-client-js"
  output   = "./client-${provider}"
}
datasource db {
  provider = "${provider}"
  url      = "${url}"
}
model User {
  id    Int     ${id}
  name  String
  token String?
  role  String  @default("user")
}
model Order {
  id      Int    ${id}
  ownerId String
  total   Int
}
`;

function clientOf(provider) {
  fs.mkdirSync(work, { recursive: true });
  const file = path.join(work, `${provider}.prisma`);
  fs.writeFileSync(file, schema(provider, DATABASES[provider]));
  const sh = (command) => execSync(command, { cwd: work, stdio: ['ignore', 'ignore', 'inherit'] });
  if (!fs.existsSync(path.join(work, 'node_modules', '@prisma', 'client'))) {
    fs.writeFileSync(path.join(work, 'package.json'), '{"private":true}');
    sh('npm install --no-audit --no-fund --loglevel=error prisma@6 @prisma/client@6');
  }
  sh(`npx prisma db push --skip-generate --schema "${file}"`);
  sh(`npx prisma generate --schema "${file}"`);
  return new (createRequire(file)(`./client-${provider}`).PrismaClient)();
}

function as(user, body, mode, work_) {
  const inputs = collect({ body });
  Object.assign(inputs, { mode, massAssignment: 'block', massBody: body });
  const found = [];
  const handle = inputs.handle;
  inputs.handle = function seen(finding) { found.push(finding.kind); return handle.call(this, finding); };
  return run(inputs, async () => {
    wiqa.setUser(user);
    try { return { answer: await work_(), found }; } catch (error) {
      if (!error.finding) throw error;
      return { refused: error.finding.kind, found };
    }
  });
}

async function cases(provider, prisma) {
  const db = wiqa.prisma(prisma);
  await prisma.user.deleteMany();
  await prisma.order.deleteMany();
  for (const [id, name, token] of [[1, 'ali', null], [2, 'sara', 'secret']]) await prisma.user.create({ data: { id, name, token } });
  for (const [id, ownerId, total] of [[1, 'ali', 10], [2, 'sara', 20], [3, 'ali', 30]]) await prisma.order.create({ data: { id, ownerId, total } });
  const total = async () => (await prisma.order.findMany()).reduce((sum, o) => sum + o.total, 0);

  const attacks = [
    ['nosql-injection', { token: { not: null } }, (b) => db.user.findFirst({ where: { token: b.token } })],
    ['nosql-injection', { token: { contains: '' } }, (b) => db.user.findMany({ where: { token: b.token } })],
    ['idor', { id: 2 }, (b) => db.order.findUnique({ where: { id: b.id } })],
    ['idor', { id: 2 }, (b) => db.order.findUnique({ where: { id: b.id }, select: { total: true } })],
    ['idor', { id: 2 }, (b) => db.order.update({ where: { id: b.id }, data: { total: 0 } })],
    ['idor', { id: 2 }, (b) => db.order.delete({ where: { id: b.id } })],
    ['idor', { ids: [1, 2] }, (b) => db.order.deleteMany({ where: { id: { in: b.ids } } })],
    ['idor', { id: 2 }, (b) => db.$transaction((tx) => tx.order.update({ where: { id: b.id }, data: { total: 0 } }))],
    ['idor', { id: 2 }, (b) => db.$transaction([db.order.delete({ where: { id: b.id } })])],
  ];
  attacks.push(['mass-assignment', { name: 'ali', role: 'admin' }, (b) => db.user.update({ where: { id: 1 }, data: b })]);
  if (provider === 'mongodb') attacks.push(
    ['nosql-injection', { token: { $ne: null } }, (b) => db.user.findRaw({ filter: { token: b.token } })],
    ['nosql-injection', { token: { $ne: null } }, (b) => db.user.aggregateRaw({ pipeline: [{ $match: { token: b.token } }] })],
    ['nosql-injection', { token: { $gt: '' } }, (b) => db.$runCommandRaw({ find: 'User', filter: { token: b.token } })],
  );
  else attacks.push(
    ['sql-injection', { n: "x' OR '1'='1" }, (b) => db.$queryRawUnsafe(`SELECT * FROM "User" WHERE name = '${b.n}'`)],
    ['sql-injection', { n: "x' OR '1'='1" }, (b) => db.$executeRawUnsafe(`UPDATE "User" SET role = 'x' WHERE name = '${b.n}'`)],
  );
  for (const [kind, body, work_] of attacks) {
    assert.equal((await as('ali', body, 'block', () => work_(body))).refused, kind, `${provider}: ${work_}`);
  }
  assert.equal(await total(), 60, `${provider}: nothing was written`);
  const harmless = [
    [{ token: 'secret' }, (d, b) => d.user.findFirst({ where: { token: b.token } })],
    [{ q: 'sar' }, (d, b) => d.user.findMany({ where: { name: { startsWith: b.q } } })],
    [{ id: 1 }, (d, b) => d.order.findUnique({ where: { id: b.id } })],
    [{ id: 3 }, (d, b) => d.order.update({ where: { id: b.id }, data: { total: 30 } })],
    [{ id: 2 }, (d, b) => d.order.findFirst({ where: { id: b.id, ownerId: 'ali' } })],
    [{ name: "it's -- fine" }, (d, b) => d.user.update({ where: { id: 1 }, data: { name: b.name } })],
    [{}, (d) => d.order.findMany({ orderBy: { id: 'asc' } })],
    [{ id: 1 }, (d, b) => d.$transaction((tx) => tx.order.findUnique({ where: { id: b.id } }))],
    provider === 'mongodb' ? [{ name: 'sara' }, (d, b) => d.user.findRaw({ filter: { name: b.name } })]
      : [{ name: "x' OR '1'='1" }, (d, b) => d.$queryRaw`SELECT * FROM "User" WHERE name = ${b.name}`],
  ];
  for (const [body, work_] of harmless) {
    const without = await work_(prisma, body);
    for (const mode of ['monitor', 'block']) {
      const { answer, refused, found } = await as('ali', body, mode, () => work_(db, body));
      assert.deepEqual([refused, found, answer], [undefined, [], without], `${provider} ${mode}: ${work_}`);
    }
  }
  await prisma.$disconnect();
  return attacks.length + harmless.length;
}

(async () => {
  wiqa.installGuards();
  wiqa.ownedBy('Order', 'ownerId');
  for (const provider of (process.argv.slice(2).length ? process.argv.slice(2) : Object.keys(DATABASES))) {
    console.log(`prisma on ${provider}: ${await cases(provider, clientOf(provider))} cases passed`);
  }
})().catch((error) => { console.error(error); process.exitCode = 1; });
