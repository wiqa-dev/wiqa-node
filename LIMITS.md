# Limits of wiqa for Node.js

What this package does not see, what it may refuse though nobody meant harm, and what to do in each case. The short list is in the [README](README.md#limits).

## Not seen

- A value the app changes in a way of its own before it goes into raw SQL or a command: letters after the first quote replaced by others, or the text cut at an uncommon length. Common changes are looked for: Arabic letters, vowels and digits made alike, accents removed, full width signs, another name before the quote, common lengths, the text reversed. Bind the parameters there; bound values need none of this.
- Sorting by a plain column the visitor names (`sort=name,price`): that is what the page is for, so list the columns you allow.
- Prisma on MongoDB, or with its own query engine (Prisma 6 and older without a driver adapter), when the client is not wrapped with `wiqa.prisma(client)`: there is no driver under it to watch.
- Ownership of records that only decide which other rows are returned (`WHERE order_id IN (SELECT id FROM orders WHERE id = ?)`), and of those an aggregate reaches after its first `$match`. A condition on another joined table that rows have to meet (`JOIN members m ON m.order_id = o.id AND m.user_id = ?`) counts as the app's own check when its column has the owner's name. A record is named by `=`, `IN`, `= ANY` or `BETWEEN` (its two ends), also in an arm of an `OR` and with a `CAST` around the id. `LIKE`, `<`, `>` and anything worked out from the id (`id + 0`) are not read, so filter by the owner there.
- `jose` when the app is bundled into one file.

## May be refused by mistake

- A text that repeats, sign for sign, a part of the statement that could be an attack by itself (`price < 5 or stock = 0` in a search whose own SQL holds those words): it is refused, bound or not, because Wiqa cannot tell who wrote it.
- A text without spaces that is a regular expression with a nested quantifier (`(a+)+`) is refused in block mode wherever it is sent, a comment on a programming forum included. Inside a sentence it passes.
- The user's text that is only an internal address (`127.0.0.1`), while the same request makes the app call a service on that address: the call is refused, unless you list the service in `internalHosts`. A sentence that quotes a full URL on another port (`it fails at http://127.0.0.1:3000/x`) passes.

## How it runs

- A listener on one `EventEmitter` that all requests share: Node runs it in the context of the code that emits, so what it does is not tied to the request that listened. A job that a request starts and that goes on after the answer is still judged with what that request sent.

## Not its job

- An upload whose text needs the file's meaning to be judged (a macro inside an Office file, a crafted font): Wiqa is not an antivirus.
- DEBUG-style settings (Node has no single flag; leaked stack traces are caught instead).
- General rate limiting (requests per minute): Wiqa bans repeat attackers (`banAfter`) and locks password guessing (`loginLimit`), but it does not count ordinary traffic; use your proxy or `express-rate-limit` for that.
