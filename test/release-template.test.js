'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const wiqa = require('..');
const { collect, run } = require('../lib/context');
const ejs = require('ejs');
const handlebars = require('handlebars');
const nunjucks = require('nunjucks');
const lodash = require('lodash');

wiqa.installGuards();

const cases = [
  ['handlebars.create compile', '{{#with "ok"}}{{this}}{{/with}}', (src) => handlebars.create().compile(src)({})],
  ['handlebars.create precompile', '{{#with "ok"}}{{this}}{{/with}}', (src) => handlebars.create().precompile(src)],
  ['lodash/template', '<%= 7*7 %>', (src) => require('lodash/template')(src)({})],
  ['lodash.runInContext template', '<%= 7*7 %>', (src) => lodash.runInContext().template(src)({})],
  ['nested lodash.runInContext template', '<%= 7*7 %>', (src) => lodash.runInContext().runInContext().template(src)({})],
  ['ejs.Template compile', '<%= 7*7 %>', (src) => new ejs.Template(src).compile()({})],
  ['nunjucks.Template constructor', '{{ 7*7 }}', (src) => new nunjucks.Template(src, new nunjucks.Environment()).render({})],
  ['nunjucks.Template object source', '{{ 7*7 }}', (src) => new nunjucks.Template({ type: 'string', obj: src }, new nunjucks.Environment(), null, true).render({})],
];

for (const [name, source, compile] of cases) {
  test(`release 8: ${name} judges source before compilation`, () => {
    const inputs = collect({ body: { source } });
    inputs.mode = 'block';
    run(inputs, () => assert.throws(() => compile(source), (error) => error.finding?.kind === 'template-injection'));
    assert.equal(inputs.blocked.kind, 'template-injection');
  });

  test(`release 8: ${name} preserves monitor results and ordinary values`, () => {
    const expected = compile(source);
    const inputs = collect({ body: { source } });
    inputs.mode = 'monitor';
    assert.equal(run(inputs, () => compile(source)), expected);
    inputs.mode = 'block';
    assert.doesNotThrow(() => run(inputs, () => compile('Hello Ali')));
  });
}

test('release 8: template constructors and factory methods retain their metadata', () => {
  assert.equal(ejs.Template.name, 'Template');
  assert.equal(ejs.Template.length, 2);
  assert.equal(new ejs.Template('hello') instanceof ejs.Template, true);
  const instance = new nunjucks.Template('hello', new nunjucks.Environment());
  assert.equal(instance instanceof nunjucks.Template, true);
  assert.equal(typeof instance.render, 'function');
  assert.equal(handlebars.create.length, 0);
  assert.equal(lodash.runInContext.length, 1);
});
