# Wiqa for Node — وِقاء

In-app protection for Node web apps. It flags user input only when it reaches a dangerous call **in a dangerous shape**: user text that changes a SQL statement or a shell command, a path that leaves its folder, a host the user chose that resolves inside your network, a MongoDB operator the user sent that reached the query, a record id that opens someone else's data, an upload that is not what it claims to be. Ordinary text, Arabic included, passes.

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

Options: `mode` (`monitor` | `block`), `logger`, `onFinding(finding, path)`, `blockMessage`, `banAfter`, `banMinutes`, `clientIpHeader`, `trustedProxies`, `eventsFile` (JSON lines, same format as wiqa-python, for the monthly report), `loginLimit`, `loginMinutes`, `hideErrors` (default `true`), `maxUpload`, `crossSite` (`off` | `log` | `block`, default `log`), `trustedOrigins` (payment pages that post back through the browser).

Record ownership (IDOR), in your auth middleware and at startup:

```js
wiqa.ownedBy('orders', 'ownerId', { sharedIf: (o) => o.public });  // a collection name, a Mongoose model or a Sequelize model
app.use((req, res, next) => { if (req.user) wiqa.setUser(req.user.id, { also: [req.user.teamId], admin: req.user.isAdmin }); next(); });
```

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
| IDOR (someone else's record, by id) | `mongodb` / Mongoose reads and single-record writes, Sequelize `afterFind`; needs `ownedBy` + `setUser`. Walking your own ids never fires |
| Login brute force | any request with a password-like field answered 400/401/403, per address + login path + account, plus a spray count per path; `loginLimit` |
| Error-page leaks | 5xx bodies with a Node stack trace or a database error (Sequelize, TypeORM, Prisma, MongoDB, pg, mysql, sqlite); replaced by a plain 500 in block mode |
| Risky settings (warned once) | session cookies without `HttpOnly`/`Secure`, CORS `*`/`null` with credentials |
| Unsafe deserialization | `node-serialize`, `js-yaml` with a JavaScript-capable schema (js-yaml 3 default), `vm.runIn*Context` / `vm.Script` / `vm.compileFunction` on data the user sent (plain, base64, hex, cookies) |
| Weak password hashing (warned once) | `crypto.createHash` / `crypto.hash` with md5 or sha1 over the request's password |
| JWT misuse (warned once) | `jsonwebtoken`: short or well-known HMAC secrets, `none` allowed in `verify` |
| Malicious uploads | multer (also `@koa/multer`; a blocked file is removed from storage), express-fileupload, formidable / koa-body, `@fastify/multipart` with `attachFieldsToBody`, `request.formData()` in fetch handlers and Hono |
| Second-order injection | text the app read back from its database in the same request (SQL rows, MongoDB documents) that changes a later SQL statement or shell command; stored text used with parameters never fires |
| Mass assignment | an `INSERT`/`UPDATE` or MongoDB insert/update that writes a privileged field (`role`, `isAdmin`, `verified`, `balance`, `plan`...) with the value the request sent for it; a value the server sets itself never fires; logged by default, `massAssignment: 'block'` to stop it |
| Open redirect | the `Location` the app sends (Express, Fastify, Koa, plain http, fetch handlers, Hono) pointing to another site the user typed, read the way browsers read it (`//evil.com`, `/\evil.com`, `https://you.com@evil.com`, tabs inside), or a `javascript:` / `data:` address; list the outside sites you send people to in `redirectHosts: ['pay.example.com', '.partner.org']` |
| Cross-site requests (CSRF) | browser requests with cookies that the browser marks cross-site; logged by default, `crossSite: 'block'` to stop them |

What counts as user input: query and form fields, JSON at any depth (also JSON or base64 sent inside a value), path segments, cookies, `User-Agent`, `Referer` and custom `X-*` headers, multipart fields and file names. Values are kept whole: padding a request with thousands of values or a very long value does not hide a payload, and a request too large or too deep to inspect whole (over 8 MB of text, 256 levels, or a fetch-handler body over `maxBody`) is reported as `oversized-input` and refused in block mode. A body parsed after wiqa ran (wiqa mounted before `express.json()`, or multer on a route) is still read when a query, command, file or connection is made. Redirects followed by `fetch` are checked hop by hop.

Not covered: Prisma (its own query engine), `jose` (ESM-only exports cannot be hooked), DEBUG-style settings (Node has no single flag; leaked stack traces are caught instead), uploads streamed with `request.file()` in Fastify, and the request body in the plain `http` adapter.

## Tests

`npm test` — 298 tests: the same attack and harmless cases as wiqa-python's `test_evasion.py`, `test_idor.py`, `test_response_checks.py`, `test_unsafe.py` and `test_v09.py`; the same apps on Express, Fastify, Koa, Hono, NestJS, a fetch handler and plain http; the real `pg`, `mysql2`, `mongodb`, `multer`, `jsonwebtoken` and `http` stacks; and `hardening.test.js`, one test per bypass found in the red-team review before the first release; and `flows.test.js`, the open-redirect bypass list from the OWASP testing guide and CWE-601, mass assignment through SQL and MongoDB, and second-order injection through a stored name, each with a legitimate twin that must pass.

Rebuild the engine: in `../wiqa-engine`, `cargo build --release --target wasm32-unknown-unknown` and copy `target/wasm32-unknown-unknown/release/wiqa_engine.wasm` to `wasm/`.
