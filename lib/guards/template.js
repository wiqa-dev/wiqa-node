'use strict';
// Template injection: the app builds a template out of user text (ejs.render('Hello ' + req.body.name)), so tags
// the user typed run on the server. Passing the text as a value ({ name: req.body.name }) is safe and never fires.
// What counts as code is the engine's to say (wiqa-engine/src/template.rs): naming a value ({{ firstName }}), as people
// do in a mail template editor, is let through; anything else is refused, except for admins (setUser(id, {admin: true})).
const engine = require('../engine');
const { current } = require('../context');
const { load, patch } = require('./load');

function check(source, syntax, name) {
  const inputs = current();
  if (!inputs || inputs.admin) return;
  const text = Buffer.isBuffer(source) ? source.toString('utf8') : source;
  if (typeof text !== 'string') return;
  const finding = engine.checkTemplate(text, inputs.strings, syntax);
  if (finding) inputs.handle({ ...finding, location: name });
}

const watched = (syntax, name) => (original) => function guarded(...args) {
  check(args[0], syntax, name);
  return original.apply(this, args);
};

// module, how to find what holds the method, method, syntax
const ENGINES = [
  ['ejs', (m) => m, 'compile', 'ejs'],
  ['handlebars', (m) => m, 'compile', 'handlebars'],
  ['handlebars', (m) => m, 'precompile', 'handlebars'],
  ['nunjucks', (m) => m.Environment?.prototype, 'renderString', 'jinja'],
  ['nunjucks', (m) => m, 'compile', 'jinja'],
  ['pug', (m) => m, 'compile', 'pug'],
  ['lodash', (m) => m, 'template', 'lodash'],
  ['underscore', (m) => m, 'template', 'ejs'],
  ['eta', (m) => m.Eta?.prototype, 'compile', 'ejs'],
];

/** ejs ships a second copy of itself for import: its functions sit on the default export. */
function watchImported() {
  if (!load('ejs')) return;
  import('ejs').then((m) => {
    if (m.default) for (const method of ['compile', 'render']) patch(m.default, method, watched('ejs', 'ejs'));
  }, () => {});
}

function install() {
  const done = [];
  for (const [name, holder, method, syntax] of ENGINES) {
    const found = load(name);
    if (!found) continue;
    try { if (patch(holder(found), method, watched(syntax, name))) done.push(`${name}.${method}`); } catch { /* frozen */ }
  }
  watchImported();
  return done;
}

module.exports = { install, check };
