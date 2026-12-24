'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const wiqa = require('..');
const { collect, run } = require('../lib/context');

wiqa.installGuards();

function render(name, work, admin = false) {
  const inputs = collect({ body: { name } });
  inputs.mode = 'block';
  return run(inputs, () => {
    if (admin) wiqa.setUser('boss', { admin: true });
    try { return work(name); } catch (error) { if (error.finding) return error.finding.kind; throw error; }
  });
}

const ejs = require('ejs');
const handlebars = require('handlebars');
const nunjucks = require('nunjucks');
const pug = require('pug');
const lodash = require('lodash');

// [engine, an attack, built from user text, given as a value]
const CASES = [
  ['ejs', '<%= 7*7 %>', (n) => ejs.render(`Hi ${n}`, { name: 'x' }), (n) => ejs.render('Hi <%- name %>', { name: n })],
  ['handlebars', '{{#with "s" as |x|}}{{x}}{{/with}}', (n) => handlebars.compile(`Hi ${n}`)({}), (n) => handlebars.compile('Hi {{{name}}}')({ name: n })],
  ['nunjucks', '{{ 7*7 }}', (n) => nunjucks.renderString(`Hi ${n}`, {}), (n) => new nunjucks.Environment(null, { autoescape: false }).renderString('Hi {{ name }}', { name: n })],
  ['pug', '#{7*7}', (n) => pug.render(`| Hi ${n}`), (n) => pug.render('| Hi !{name}', { name: n })],
  ['lodash', '${ 7*7 }', (n) => lodash.template(`Hi ${n}`)({}), (n) => lodash.template('Hi <%= name %>')({ name: n })],
];

for (const [name, attack, built, given] of CASES) {
  test(`${name}: user text in the template's code is refused, as a value it is only text`, () => {
    assert.equal(render(attack, built), 'template-injection');
    assert.equal(render(attack, given), `Hi ${attack}`);
    for (const ordinary of ['Mohamed', 'محمد علي', "O'Brien (sales), 100% & more", 'a < b > c = d']) assert.equal(render(ordinary, given), `Hi ${ordinary}`);
    assert.equal(render('Mohamed (sales)', built), 'Hi Mohamed (sales)');
    assert.notEqual(render(attack, built, true), 'template-injection');
  });
}

test('a mail template that names values is let through', () => {
  assert.equal(render('Dear {{ first_name }}', (t) => handlebars.compile(t)({ first_name: 'Ali' })), 'Dear Ali');
  assert.equal(render('Dear <%= name %>', (t) => ejs.render(t, { name: 'Ali' })), 'Dear Ali');
});

test('ejs loaded with import is watched too', async () => {
  const imported = (await import('ejs')).default;
  await new Promise((resolve) => { setTimeout(resolve, 20); });
  assert.equal(render('<%= 7*7 %>', (n) => imported.render(`Hi ${n}`)), 'template-injection');
});
