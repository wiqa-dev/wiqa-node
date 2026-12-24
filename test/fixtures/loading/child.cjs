'use strict';
// A CommonJS app: the order wiqa and the libraries are loaded in comes from ORDER (see loading.test.js).
const { view, loadAll } = require('./probes.cjs');
const { drive } = require('./drive.cjs');

const { ORDER: order, MODE: mode, WIQA_ROOT: root, WIQA_COPY: copy } = process.env;
const servers = Boolean(process.env.WIQA_DATABASES);
let mods;
let h;
if (order === 'after' || order === 'after-fn') { mods = loadAll(require); h = view(mods, order === 'after'); } // the app was loaded first
let front = null;
if (order !== 'off') {
  if (order === 'copies3') require(copy);
  const wiqa = require(root);
  front = wiqa;
  if (order === 'twice') { wiqa.installGuards(); require(`${root}/lib/core`).installGuards(); }
  if (order.startsWith('copies')) { const other = require(copy); if (order === 'copies2') front = other; }
}
if (!mods) { mods = loadAll(require); h = view(mods, false); }
drive({
  mods, h, onlyServers: servers,
  wrap: (handler, logger) => (front ? front.http(handler, { mode, logger }) : handler),
});
