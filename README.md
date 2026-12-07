# Wiqa for Node — وِقاء

In-app protection for Node web apps. It flags user input only when it reaches a dangerous call **in a dangerous shape**: user text that changes a SQL statement or a shell command, a path that leaves its folder, a host the user chose that resolves inside your network, or a MongoDB operator the user sent that reached the query. Ordinary text, Arabic included, passes.

The checks run in the Wiqa engine, written in Rust and compiled to WebAssembly (`wasm/wiqa_engine.wasm`, ~100 KB, no native build). This package hooks the calls and the frameworks.

## Use

Require wiqa **first**, before your database drivers and `child_process`:

```js
const wiqa = require('wiqa');            // first line
const express = require('express');
const app = express();
app.use(express.json());
app.use(wiqa.express({ mode: 'monitor' }));   // watch first, then 'block'
```

| Framework | How |
|---|---|
| Express | `app.use(wiqa.express(opts))` after the body parsers |
| Fastify | `await fastify.register(wiqa.fastify(opts))` |
| Koa | `app.use(wiqa.koa(opts))` after the body parser |
| Hono | `app.use(wiqa.hono(opts))` |
| NestJS (Express) | `imports: [wiqa.nestModule(opts)]` · on Fastify: `app.register(wiqa.fastify(opts))` |
| Next.js route handlers, Remix, SvelteKit, Bun/Deno serve | `export const POST = wiqa.fetch(handler, opts)` |
| Plain `http` | `http.createServer(wiqa.http(handler, opts))` (query and path only; the body is the handler's) |

Options: `mode` (`monitor` | `block`), `logger`, `onFinding(finding, path)`, `blockMessage`, `banAfter`, `banMinutes`, `clientIpHeader`, `trustedProxies`, `eventsFile` (JSON lines, same format as wiqa-python, for the monthly report).

In block mode the request gets `403 {"error":"blocked_by_wiqa","kind":...,"reference":...}` — even when the app catches the error and tries to answer 200 or 500.

## What it covers

| Attack | Hooked at |
|---|---|
| SQL injection | `node:sqlite`, `better-sqlite3`, `sqlite3`, `pg`, `mysql2` (so also Knex, Sequelize, TypeORM, Drizzle, Kysely) |
| NoSQL injection, `$where` JS injection, `$regex` ReDoS | the `mongodb` driver (also used by Mongoose) |
| Command injection | `child_process` exec / spawn / execFile (+ sync), and `ChildProcess#spawn` |
| Path traversal | `fs` callback, sync and promises APIs, including paths built with `path.join` |
| SSRF | every TCP connection (`net.Socket#connect`: http, https, undici, drivers) and `fetch` |
| NoSQL operators, ReDoS, XSS in the request | at the door, before the app runs |

Not yet in Node (present in wiqa-python): IDOR, login brute force, error-page leaks, cookie/CORS settings, unsafe deserialization, weak password hashing, JWT misuse, malicious uploads, cross-site requests. Prisma runs its own query engine and is not hooked.

## Tests

`npm test` — 206 tests: the same attack and harmless cases as wiqa-python's `test_evasion.py`, the same app on Express, Fastify, Koa, Hono, NestJS, a fetch handler and plain http, and the real `pg`, `mysql2`, `mongodb` and `http` stacks.

Rebuild the engine: in `../wiqa-engine`, `cargo build --release --target wasm32-unknown-unknown` and copy `target/wasm32-unknown-unknown/release/wiqa_engine.wasm` to `wasm/`.
