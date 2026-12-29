# Wiqa for Node (وِقاء)

[![tests](https://github.com/wiqa-dev/wiqa-node/actions/workflows/tests.yml/badge.svg)](https://github.com/wiqa-dev/wiqa-node/actions/workflows/tests.yml)
[![npm](https://img.shields.io/npm/v/wiqa.svg)](https://www.npmjs.com/package/wiqa)
[![License: FSL-1.1-ALv2](https://img.shields.io/badge/license-FSL--1.1--ALv2-blue.svg)](LICENSE)

```bash
npm install wiqa
```

In-app protection for Node web apps (Node 20 or newer): Express, Fastify, Koa, Hono, NestJS, Next.js and plain `http`. Free, no dependencies, and nothing leaves your server. Website: [wiqa.shift-agency.net](https://wiqa.shift-agency.net) · Python: [wiqa-python](https://github.com/wiqa-dev/wiqa-python) · [العربي ↓](#بالعربي)

It flags user input only when it reaches a dangerous call **in a dangerous shape**: user text that changes a SQL statement or a shell command, a path that leaves its folder, a host the user chose that resolves inside your network, a MongoDB operator where a value belongs, a record id that opens someone else's data, an upload that is not what it claims to be. Ordinary text, Arabic included, passes.

The checks run in the Wiqa engine, written in Rust and compiled to WebAssembly (`wasm/wiqa_engine.wasm`, ~300 KB, no native build). This package hooks the calls and the frameworks.

### New in 0.7

- Secrets in links stay out of the log: a password reset, an email confirmation or an invite link is written as `/reset/***`. Name links of your own in `hidePaths`.
- A false alarm is gone: a visitor who typed just `order` or `from` was refused in block mode when a statement had a bound value named `:order_id` or `:from`.
- Rows of a statement prepared when the server starts, or read with `iterate()`, are watched too: a dangerous text stored in one of them and glued into a later statement is caught.
- 0.7.1: the same for rows read as a stream, through a cursor or one by one (mysql2, pg, sqlite3). `connection.prepare()` of mysql2 is judged. With `ownedBy(..., { sql: true })`, a prepared sqlite3 statement no longer throws, and an id given to `prepare()` or `bind()`, or to a prepared mysql2 statement, is asked about too.

**Updating:** `npm install wiqa` keeps an older 0.x version that package.json already names. Use `npm install wiqa@latest`, then restart the app. Your code stays as it is. All changes: [releases](https://github.com/wiqa-dev/wiqa-node/releases).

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
| Plain `http` | `http.createServer(wiqa.http(handler, opts))` (the body is checked and then handed to the handler; in block mode a JSON, form or plain text body over `maxBody` is refused, so raise it if you take big JSON) |

- `monitor`: nothing changes for your users. Each finding is logged (`logger.warn`) with the reason in Arabic and English and how to fix it.
- `monitor` also means a mistake of Wiqa's own never reaches your app: the check that failed is skipped and a warning names it. In `block` that request fails instead, so an attack cannot get through by breaking a check.
- `block`: the dangerous call is stopped before it runs and the request gets `403`, even when your code catches the error and tries to answer 200 or 500.

### All options

A name that is not in this table does nothing, and the log says so. Every adapter takes the same options: `wiqa.express(opts)`, `wiqa.fastify(opts)`, `wiqa.koa(opts)`, `wiqa.hono(opts)`, `wiqa.fetch(handler, opts)`, `wiqa.http(handler, opts)`, `wiqa.nestModule(opts)`.

| Option | Default | What it does |
|---|---|---|
| `mode` | `'monitor'` | `'monitor'` logs only; `'block'` stops the attack with a 403 |
| `logger` | `console` | anything with `warn(line)` and `error(line)` (pino, winston...) |
| `onFinding` | none | `onFinding(finding, path)` for each finding, to send it to your own alerts |
| `guardQueries` | `true` | `false` checks the request only, with no hooks on the database, commands, files and connections |
| `blockMessage` | `'تم رفض الطلب لأسباب أمنية. / Request blocked for security reasons.'` | the `detail` text a blocked user sees |
| `banAfter` | `0` (off) | ban an address after this many attacking requests within `banMinutes` |
| `banMinutes` | `15` | how long a ban lasts, and the window attacks are counted in |
| `bansFile` | none | a file bans are written to: they survive a restart and hold in every process that uses the same file (PM2, cluster). Attacks are still counted per process |
| `banMessage` | Arabic + English, with `{minutes}` | the `detail` a banned user sees |
| `clientIpHeader` | none | the header your proxy puts the visitor's address in: `'cf-connecting-ip'` behind Cloudflare, `'x-real-ip'` or `'x-forwarded-for'` behind nginx |
| `trustedProxies` | `1` | how many of your proxies add to `X-Forwarded-For` (it is read from the right) |
| `loginLimit` | `0` (off) | failed sign-ins on one account from one address before its next sign-in answers 429 |
| `loginMinutes` | `15` | how long a login lock lasts |
| `hideErrors` | `true` | in block mode, a 5xx page that shows a stack trace or a database error is replaced by a plain 500 with a reference |
| `maxBody` | `1000000`, `8000000` for plain http | fetch handlers, Hono and plain http: a JSON, form or plain text body over this size is refused as `oversized-input`; a body of another type that starts like one JSON document is refused too; anything else (a big CSV, XML or NDJSON import) goes on, with a line in the log that it was not read |
| `maxUpload` | `20000000` | fetch handlers: a multipart body up to this size is judged before your handler runs, a bigger one piece by piece while the handler reads it. On the other frameworks uploads of any size are judged piece by piece, each piece before your parser gets it |
| `crossSite` | `'log'` | requests the browser marks as coming from another site with your cookies (CSRF): `'off'`, `'log'` or `'block'` |
| `trustedOrigins` | `[]` | sites allowed to post back through the browser, such as a payment page: `['https://accept.paymob.com']` |
| `redirectHosts` | `[]` | outside sites the app may send visitors to: `['pay.example.com', '.partner.org']` (a leading dot allows subdomains) |
| `massAssignment` | `'log'` | privileged fields saved straight from the request: `'off'`, `'log'` or `'block'` |
| `internalHosts` | `[]` | internal services users may name, exactly: `['10.0.0.5:9100']`. Passes only when the user sent the address alone; a URL to it is still judged |
| `htmlFields` | `{}` | body fields that hold HTML on purpose, by path (`*` is one part of it): `{ '/admin/posts/*': ['content', 'blocks.html'] }`. Skips the XSS check only, so clean the HTML before showing it |
| `paths` | `{}` | what is only logged on one path (`*` is one part of it): `{ '/webhooks/github': 'monitor', '/admin/posts/*': ['xss'] }`. See [Exceptions for one path](#exceptions-for-one-path) |
| `hidePaths` | `[]` | links with a secret in them, for the log: what stands in the place of `*` is written as `***`: `['/share/*']`. What follows a word like `reset`, `verify`, `invite` or `token`, and long random parts, are hidden without it, so a long order number of mixed letters and digits is hidden too. `onFinding` still gets the real path |
| `peer` | none | `wiqa.fetch` only: `(request, ...rest) => address`, the visitor's address when your platform gives it outside the headers |
| `eventsFile` | none | a JSON-lines file of events for the monthly report (times, kinds, paths and addresses; never what was typed) |

### Exceptions for one path

```js
app.use(wiqa.express({
  mode: 'block',
  paths: {
    '/webhooks/github': 'monitor',   // nothing is refused here, everything is still logged
    '/admin/posts/*': ['xss'],       // the XSS check only logs here, every other check still refuses
  },
}));
```

- The path has to be written exactly as declared; one final `/` is ignored and `*` stands for exactly one part. `//`, `%2F`, `..` or upper case do not get the exception.
- Nothing is excepted by default, and a mistake in a path or in the name of a check stops the app at start.
- Attacks on a path set to `'monitor'`, and findings of a check that is turned off, ban nobody. A path set to `'monitor'` also answers banned addresses.
- The names are the kinds you see in the log: `sql-injection`, `xss`, `nosql-operator`, `path-traversal`, `ssrf`, `idor`, `cross-site-request`, `malicious-upload`...

Keep the exception as small as you can: name the check before you turn a whole path to `'monitor'`.

### What a blocked user sees

```json
{"detail": "تم رفض الطلب لأسباب أمنية. / Request blocked for security reasons.",
 "error": "blocked_by_wiqa", "kind": "sql-injection", "reference": "9f3a1c2e"}
```

The explanation and the fix stay in your log. The user gets only a `reference` that matches the log line (`ref=9f3a1c2e`), so support can find the exact event. Change the text with `blockMessage`.

### Temporary bans for repeat attackers (optional)

```js
app.use(wiqa.express({
  mode: 'block',
  banAfter: 5,                          // 5 attacking requests within banMinutes -> banned
  banMinutes: 15,
  clientIpHeader: 'cf-connecting-ip',   // behind Cloudflare
}));
```

A banned address gets `403` with `error: "banned_by_wiqa"` and a `Retry-After` header. In monitor mode nobody is banned; the log says `would-ban`, so you can pick a threshold safely. Behind a proxy every request seems to come from the proxy, so **set `clientIpHeader`**, or one attacker could get everyone banned; wiqa warns if it sees a proxy without it, and never bans loopback addresses. Bans live in memory per process.

### Behind nginx or Cloudflare: which header

Wiqa needs the visitor's real address for bans, login limits and the report. Pick the header from what sits in front of your app:

| In front of the app | `clientIpHeader` | Also do |
|---|---|---|
| Nothing (Node faces the internet) | leave it unset | |
| nginx with `proxy_set_header X-Real-IP $remote_addr;` | `'x-real-ip'` | |
| nginx with only `X-Forwarded-For` | `'x-forwarded-for'` | `trustedProxies: 1` (one proxy of yours) |
| Cloudflare (orange cloud), then nginx | `'cf-connecting-ip'` | let the server answer only Cloudflare's addresses ([list](https://www.cloudflare.com/ips/)), or anyone can skip Cloudflare, send a fake `CF-Connecting-IP`, dodge bans and get someone else banned |

A header your own proxy does not overwrite can be faked by the visitor, so name only one your proxy sets.

### Login brute force, error pages and settings

```js
app.use(wiqa.express({ mode: 'block', loginLimit: 5, loginMinutes: 15 }));
```

- `loginLimit`: a request with a password-like field (`password`, `passphrase`, `otp`, `pin`, also nested or in GraphQL `variables`) answered 400/401/403 is one failed sign-in. After `loginLimit` failures on one account from one address, signing in to it from there answers `429` for `loginMinutes`, on every path. The path is not looked at, so a form with a password that is refused elsewhere (a sign-up answered 400) counts too, once: the same form sent again after the 400 with the same password, to correct a phone number for example, is no new guess. Where the password itself is what your sign-up refuses, answer `422` or set the path aside: `paths: { '/signup': ['brute-force'] }`. A success on the same account clears its count; 4 × `loginLimit` failures across any accounts lock every sign-in from the address. Requests without a password field (an expired token answered 401) never count. A sign-in from the server itself (`127.0.0.1`) is never locked, so try it from another address.
- `hideErrors`: in block mode a 5xx body with a Node stack trace or a database error (Sequelize, TypeORM, Prisma, MongoDB, pg, mysql, sqlite) is replaced by `{"detail": "حصل خطأ في السيرفر. / Something went wrong on our side.", "reference": ...}`; the original is logged.
- Settings, warned once per process: session cookies without `HttpOnly` (or `Secure` over HTTPS), CORS that sends credentials to `*` or `null`.

### Monthly report in Arabic

`eventsFile: '/var/log/wiqa/events.jsonl'` writes one line per event (time, kind, path, address, blocked or not; never what was typed). The folder must exist and be writable by the app's user.

At the end of the month, one command turns that file into one Arabic page for the site owner, from the app's folder (where wiqa is installed):

```bash
npx wiqa report /var/log/wiqa/events.jsonl --month 2026-12 --site "متجر الريحان" -o report.html
```

- `--month` defaults to this month, `--site` is the name shown at the top, `-o` the page to write.
- The page holds counts, kinds, attacked paths, days, bans and code weaknesses to fix; nothing the attacker typed, because the file never had it. Open it, print it to PDF, send it.
- It is the same page `python -m wiqa.report` makes from the same file, so a team with apps in both languages gets one format.

### Stop users opening each other's records (IDOR, opt-in)

In your auth middleware and at startup:

```js
wiqa.ownedBy('orders', 'ownerId', { sharedIf: (o) => o.public });  // a collection name, a Mongoose model or a Sequelize model
app.use((req, res, next) => { if (req.user) wiqa.setUser(req.user.id, { also: [req.user.teamId], admin: req.user.isAdmin }); next(); });
```

A request is flagged only when the user named the record (its id is in the path or an id-like field), and the record belongs to someone else. A user opening their own records in order is never stopped. The id is recognised in its other spellings too (`02001`, `2001abc`, an upper-case UUID or ObjectId).

**Prisma**: wrap the client once, then use the model's name in `ownedBy`:

```js
const prisma = wiqa.prisma(new PrismaClient({ adapter }));
wiqa.ownedBy('Order', 'ownerId');
```

**SQL written by hand** (`pg`, `mysql2`, `better-sqlite3`, `sqlite3`, `node:sqlite`, Knex, Sequelize bulk statements): name the table and add `sql: true`.

```js
wiqa.ownedBy('orders', 'owner_id', { sql: true });
```

Before a `SELECT`, `UPDATE` or `DELETE` that names that table's records by an id from the request, Wiqa reads their owner column with one extra query on the same connection. The record may come from a joined table, a `WITH` or a subquery. In block mode, if that query fails (a timeout, a lost connection), your statement does not run and your code gets the database's error. When the column does not exist the rule is switched off, with a warning. A new rule can start with `{ sql: true, monitor: true }`, which only logs.

`wiqa.prisma` also refuses a filter operator the user sent as a value (`{"token": {"not": null}}` into `where: { token: req.body.token }`). Admins, `also` and `sharedIf` never fire; requests without `setUser` are not checked.

## What it covers

| Attack | Hooked at |
|---|---|
| SQL injection | `node:sqlite`, `better-sqlite3`, `sqlite3`, `pg`, `mysql2` (so also Knex, Sequelize, TypeORM, Drizzle, Kysely, and Prisma 7 with a driver adapter: tested on Prisma 7.10 with `adapter-pg`; Prisma 6 with its own engine through `wiqa.prisma(client)`: raw statements, tested on SQLite) |
| NoSQL injection, `$where` JS injection, `$regex` ReDoS | the `mongodb` driver (also used by Mongoose); Prisma with `wiqa.prisma(client)`: `where` operators, `findRaw`, `aggregateRaw`, `$runCommandRaw` (tested on Prisma 6 with MongoDB) |
| XML external entities | `libxmljs2` and `libxmljs` with `noent: true` (other parsers never open outside files) |
| Command injection | `child_process` exec / spawn / execFile (+ sync), and `ChildProcess#spawn` |
| Path traversal | `fs` callback, sync and promises APIs, including paths built with `path.join` |
| SSRF | every TCP connection (`net.Socket#connect`: http, https, undici, drivers) and `fetch` |
| NoSQL operators, ReDoS, XSS in the request | at the door, before the app runs |
| IDOR (someone else's record, by id) | `mongodb` / Mongoose reads, lists by id, writes to one or many records, `bulkWrite`, and `aggregate` by its first `$match`; Sequelize `afterFind`; Prisma with `wiqa.prisma(client)`; SQL written by hand with `sql: true`, also when the table is joined, in a `WITH` or in a subquery whose rows are returned; needs `ownedBy` + `setUser`. Walking your own ids never fires |
| Login brute force | any request with a password-like field answered 400/401/403, per address + account, plus a count of all accounts per address; `loginLimit` |
| Error-page leaks | 5xx bodies with a Node stack trace or a database error (Sequelize, TypeORM, Prisma, MongoDB, pg, mysql, sqlite); replaced by a plain 500 in block mode |
| Risky settings (warned once) | session cookies without `HttpOnly`/`Secure`, CORS `*`/`null` with credentials |
| Unsafe deserialization | `node-serialize`, `js-yaml` with a JavaScript-capable schema (js-yaml 3 default), `vm.runIn*Context` / `vm.Script` / `vm.compileFunction` on data the user sent (plain, base64, hex, cookies) |
| Template injection | user text that is code inside a template the app builds (`ejs.render('Hi ' + name)`): `ejs`, `handlebars`, `nunjucks`, `pug`, `lodash.template`, `underscore`, `eta`. User text passed as a value never fires, a template that only names values (`{{ first_name }}`) passes, and admins (`setUser(id, { admin: true })`) are not checked |
| Weak password hashing (warned once) | `crypto.createHash` / `crypto.hash` with md5 or sha1 over the request's password |
| JWT misuse (warned once) | `jsonwebtoken`: short or well-known HMAC secrets, `none` allowed in `verify`; `jose`: short or well-known HMAC secrets, `UnsecuredJWT` |
| Malicious uploads, any size, judged piece by piece before the app gets each piece | every parser that reads the request itself: multer (also `@koa/multer`; a blocked file is removed from storage), express-fileupload, formidable / koa-body, `@fastify/multipart` (with `attachFieldsToBody`, or streamed with `request.file()` / `parts()`), `request.formData()` in fetch handlers and Hono |
| Second-order injection | text the app read back from its database in the same request (SQL rows, MongoDB documents) that changes a later SQL statement or shell command; stored text used with parameters never fires |
| Mass assignment | an `INSERT`/`UPDATE` or MongoDB insert/update that writes a privileged field (`role`, `isAdmin`, `verified`, `balance`, `plan`...) with the value the request sent for it; a value the server sets itself never fires; logged by default, `massAssignment: 'block'` to stop it |
| Open redirect | the `Location` the app sends (Express, Fastify, Koa, plain http, fetch handlers, Hono) pointing to another site the user typed, read the way browsers read it (`//evil.com`, `/\evil.com`, `https://you.com@evil.com`, tabs inside), or a `javascript:` / `data:` address; list the outside sites you send people to in `redirectHosts: ['pay.example.com', '.partner.org']` |
| Cross-site requests (CSRF) | browser requests with cookies that the browser marks cross-site; logged by default, `crossSite: 'block'` to stop them |

What counts as user input: query and form fields, JSON at any depth (also JSON or base64 sent inside a value), path segments, cookies, `User-Agent`, `Referer` and custom `X-*` headers, multipart fields and file names. For SQL and shell commands a value is also looked for as an app may have changed it first: in capitals, one item or one word of it, decoded once more, without tags or with other spaces. Values are kept whole: padding a request with thousands of values or a very long value does not hide a payload, and a request too large or too deep to inspect whole (over 8 MB of text, 256 levels, or a fetch-handler body over `maxBody`) is reported as `oversized-input` and refused in block mode. A body parsed after wiqa ran (wiqa mounted before `express.json()`, or multer on a route) is still read when a query, command, file or connection is made. Redirects followed by `fetch` are checked hop by hop.

## Limits

- A column the visitor names in `ORDER BY` passes. Allow only the columns you mean.
- Text that your own code changes in an unusual way before it goes into raw SQL can be missed. Bind your parameters.
- Prisma with its own engine, or on MongoDB, is watched only through `wiqa.prisma(client)`.
- Someone else's record is found by its id. A record that is only a condition for other rows is not judged, so filter by the owner there.
- A value that is only a nested regular expression (`(a+)+`), or only an internal address your app calls in the same request, is refused.
- It is no antivirus and no general rate limiter, and it does not replace fixing the code.

Each of these in detail, and the rarer ones: [LIMITS.md](https://github.com/wiqa-dev/wiqa-node/blob/main/LIMITS.md).

## بالعربي

وِقاء لـ Node بتشتغل جوه تطبيقك: بتشوف الأمر اللي الكود هيبعته للداتابيز أو للسيرفر بالظبط، وبتوقف الهجمة قبل ما تتنفذ، وبتكتب في اللوج اللي حصل بالعربي ومعاه الحل.

```js
const wiqa = require('wiqa');                 // أول سطر في التطبيق
app.use(express.json());
app.use(wiqa.express({ mode: 'monitor' }));   // راقب الأول، ولما تطمن خليها 'block'
```

- **كل الإعدادات** في جدول «All options» فوق: الرسالة اللي المستخدم بيشوفها (`blockMessage`)، الحظر المؤقت (`banAfter` و`banMinutes`)، تخمين الباسوردات (`loginLimit` و`loginMinutes`)، إخفاء صفحات الأخطاء (`hideErrors`)، المواقع المسموح التحويل لها (`redirectHosts`)، والحقول الحساسة (`massAssignment`).
- **لو ورا Cloudflare أو nginx** لازم تحدد `clientIpHeader`، وإلا كل الطلبات هتبان جاية من نفس العنوان.
- **المستخدم المحظور** بياخد 403 ومعاها رقم مرجع، والتفاصيل في اللوج عندك بس.
- **التقرير الشهري بالعربي**: شغّل `eventsFile: '/var/log/wiqa/events.jsonl'`، وآخر الشهر اكتب `npx wiqa report /var/log/wiqa/events.jsonl --month 2026-12 --site "اسم موقعك" -o report.html` من فولدر التطبيق. هتطلعلك صفحة واحدة تبعتها لصاحب الموقع.
- **بيانات حد تاني** (IDOR): قولها مين المستخدم بـ `wiqa.setUser(user.id)` ومين صاحب السجل بـ `wiqa.ownedBy('orders', 'owner_id', { sql: true })`. وبتمسكها كمان لو الأوردر جه عن طريق JOIN أو subquery. من غير `setUser` الفحص ده مش بيشتغل.
- **أسرار اللينكات**: لينك زي تغيير الباسورد بيتكتب في اللوج `/reset/***`. ولو عندك لينكات خاصة فيها سر، سمّيها في `hidePaths`.
- **التحديث**: `npm install wiqa@latest` وبعدها restart. من غير `@latest` ممكن تفضل على النسخة القديمة. والكود بتاعك مش بيتغير فيه حاجة.
- **مش بتعمل** حد لعدد الطلبات العادي في الدقيقة (rate limit): ده شغل الـ proxy أو `express-rate-limit`.

## Tests

`npm test` runs 585 tests. On top of them, before each release:

- the real `pg`, `mysql2` and `mongodb` drivers against real PostgreSQL, MySQL and MongoDB servers, and real Prisma 6 with its own engine on MongoDB and SQLite;
- the oldest and the newest supported version of the main frameworks and drivers, in off, monitor and block mode (`node test/versions/run.js`);
- the test suites of Express, multer and mysql2 themselves with Wiqa loaded (`test/upstream`), to catch any change in how they behave;
- the published package installed in an empty project on a real MySQL server;
- hundreds of requests at once, each judged by its own input only.

84,303 real Arabic texts (Tatoeba, Wikipedia, names from Wikidata) went through every check with `node bench/arabic.js <files>`: none was stopped.

A separate trial sends the same requests to one app with and without Wiqa: an attack counts as stopped only if it works without it, and an ordinary request counts as passed only if its answer is unchanged.

Rebuild the engine: in `../wiqa-engine`, `cargo build --release --target wasm32-unknown-unknown` and copy `target/wasm32-unknown-unknown/release/wiqa_engine.wasm` to `wasm/`.

## License

[FSL-1.1-ALv2](LICENSE) (Functional Source License). In short, and the license text is what counts:

- **You can** use Wiqa for free in your own apps, commercial ones included, and set it up in your clients' apps.
- **You can** read, change and share the code.
- **You cannot** offer it, or a modified copy, as a commercial product or service that competes with Wiqa.
- Each version also becomes available under Apache-2.0 two years after its release.

Versions up to 0.2.0 were released under Apache-2.0 and stay under it.

<div dir="rtl">

### الرخصة بالعربي

مجانية على مواقعك ومواقع عملائك، حتى لو بتكسب منها. الممنوع إن حد ياخد وِقاء أو نسخة معدلة منها ويبيعها كمنتج منافس. وكل نسخة بتبقى متاحة كمان برخصة Apache-2.0 بعد سنتين من نزولها.

</div>
