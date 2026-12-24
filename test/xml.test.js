'use strict';
// XML external entities. libxmljs2 is a native package: CI installs it, elsewhere a stand-in with its functions is used.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { collect, run } = require('../lib/context');
const { check, install } = require('../lib/guards/xml');

const EVIL = '<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>';
const kindOf = (work) => {
  const inputs = collect({ body: 'xml' });
  inputs.mode = 'block';
  return run(inputs, () => { try { return work(); } catch (error) { return error.finding?.kind || error.message; } });
};

test('a document that names an outside file is refused only when entities are turned on', () => {
  const judge = (source, options) => kindOf(() => check(source, options, 'libxmljs2.parseXml'));
  for (const source of [EVIL, Buffer.from(EVIL), Buffer.from(EVIL, 'utf16le'), new Uint8Array(Buffer.from(EVIL)), EVIL.replace('SYSTEM', 'PUBLIC "x"'),
    '<!DOCTYPE a [<!ENTITY % x SYSTEM "http://10.0.0.1/x">%x;]><a/>', EVIL.replace('x SYSTEM', '\n x\tSYSTEM\n'),
    '<!DOCTYPE a [<!ENTITY % p "<!ENT&#x49;TY x SYSTEM \'file:///etc/passwd\'>"> %p;]><a>&x;</a>',
    "<?xml version='1.0' encoding='UTF-7'?>+ADwAIQ-ENTITY x SYSTEM"]) {
    assert.equal(judge(source, { noent: true }), 'xml-external-entity');
    assert.equal(judge(source, { replaceEntities: true }), 'xml-external-entity');
    assert.equal(judge(source, undefined), undefined);
    assert.equal(judge(source, { noblanks: true }), undefined);
  }
  for (const source of ['<a>ENTITY SYSTEM</a>', '<!DOCTYPE a [<!ENTITY x "text">]><a>&x;</a>',
    '<?xml version="1.0" encoding="windows-1256"?><!DOCTYPE a [<!ENTITY % p "x"><!ENTITY y "&#65;">]><a>&y;</a>', '', null, 5]) {
    assert.equal(judge(source, { noent: true }), undefined);
  }
  assert.doesNotThrow(() => check(EVIL, { noent: true }, 'x')); // outside a request
});

const real = (() => { try { return require('libxmljs2'); } catch { return null; } })();
test('libxmljs2 itself', { skip: !real && 'libxmljs2 is not installed' }, () => {
  install();
  for (const parse of [real.parseXml, real.parseXmlString, real.Document.fromXml]) {
    if (parse) assert.equal(kindOf(() => parse(EVIL, { noent: true })), 'xml-external-entity');
  }
  assert.equal(kindOf(() => real.parseXml('<a>hi</a>', { noent: true }).root().text()), 'hi');
});
