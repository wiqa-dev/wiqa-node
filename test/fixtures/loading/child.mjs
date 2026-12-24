// An ES module app: ORDER says whether wiqa is imported before the libraries (and their named imports), after, or not at all.
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';

const { ORDER: order, MODE: mode, WIQA_ROOT: root, WIQA_COPY: copy } = process.env;
const require = createRequire(import.meta.url);
const { view } = require('./probes.cjs');
const { drive } = require('./drive.cjs');
const wiqaUrl = (dir) => pathToFileURL(`${dir}/index.js`).href;
const servers = Boolean(process.env.WIQA_DATABASES);

let front = null;
const loadWiqa = async () => {
  if (order === 'copies3') await import(wiqaUrl(copy));
  front = (await import(wiqaUrl(root))).default;
  if (order === 'twice') { front.installGuards(); (await import(pathToFileURL(`${root}/lib/core.js`).href)).default.installGuards(); }
  if (order.startsWith('copies')) { const other = (await import(wiqaUrl(copy))).default; if (order === 'copies2') front = other; }
};
if (order !== 'off' && order !== 'after') await loadWiqa();
const libs = await import('./libs.mjs');
if (order === 'after') await loadWiqa();
const h = view(libs.mods, true);
for (const name of Object.keys(Object.getOwnPropertyDescriptors(libs.named))) Object.defineProperty(h, name, { get: () => libs.named[name], enumerable: true, configurable: true });
drive({
  mods: libs.mods, h, onlyServers: servers,
  wrap: (handler, logger) => (front ? front.http(handler, { mode, logger }) : handler),
});
