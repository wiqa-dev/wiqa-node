'use strict';
// Loaded before a library's own test suite (node --require). Wiqa is on and every call counts as made during a
// request, so the suite says whether Wiqa changes anything the library promises. See run.js.
const { AsyncLocalStorage } = require('node:async_hooks');

const { getStore } = AsyncLocalStorage.prototype;
let always;
let ours; // wiqa's own storage: the first one asked while wiqa answers setUser below
AsyncLocalStorage.prototype.getStore = function store() { return getStore.call(this) ?? (this === ours ? always : undefined); };
const wiqa = require('../..');
const { collect, current } = require('../../lib/context');

always = collect({ queryPairs: [['name', 'wiqa-upstream-user']], body: { id: 987654321, note: 'wiqa upstream note' }, path: '/' });
always.mode = process.env.WIQA_MODE || 'monitor';
always.report = (finding) => process.stderr.write(`[wiqa finding] ${JSON.stringify(finding)}\n`);
const plain = AsyncLocalStorage.prototype.getStore;
AsyncLocalStorage.prototype.getStore = function first() { ours ??= this; return plain.call(this); };
current();
AsyncLocalStorage.prototype.getStore = plain;
if (current() !== always) throw new Error('the request context is not on');
wiqa.ownedBy('wiqa_upstream_orders', 'owner_id', { sql: true });
wiqa.setUser('wiqa-upstream-user');
