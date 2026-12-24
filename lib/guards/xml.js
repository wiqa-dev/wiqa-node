'use strict';
// XML external entities: <!ENTITY x SYSTEM "file:///etc/passwd"> makes the parser read a file or an address of the server's.
// libxmljs and libxmljs2 only do it when the app turns entities on ({ noent: true }), so nothing else is looked at.
// The parsers written in JavaScript (fast-xml-parser, xml2js, @xmldom/xmldom) never open anything.
const { current, harmless } = require('../context');
const { load, patch } = require('./load');

// or a declaration put together out of character references: <!ENTITY % a "<!ENT&#x49;TY ...">
const EXTERNAL = /<!ENTITY\s+(?:(?:%\s+)?[^\s>]+\s+(?:SYSTEM|PUBLIC)\s|%\s+[^\s>]+\s+(?:"[^"]*&#|'[^']*&#))/;
// encodings that can write "<!ENTITY" in other letters; no real document uses them
const DISGUISED = /<\?xml[^>]{0,200}?encoding\s*=\s*["'][^"'>]{0,40}?(?:utf-?7|java|c99)/i;

const check = harmless('xml', function check(source, options, name) {
  const inputs = current();
  if (!inputs || !(options?.noent || options?.replaceEntities)) return;
  // UTF-16 without its zero bytes is plain text where it matters
  const bytes = ArrayBuffer.isView(source) ? Buffer.from(source.buffer, source.byteOffset, source.byteLength) : null;
  const text = bytes ? bytes.toString('latin1').replaceAll('\0', '') : source;
  if (typeof text === 'string' && (EXTERNAL.test(text) || DISGUISED.test(text.slice(0, 256)))) {
    inputs.handle({ kind: 'xml-external-entity', location: name, detail: 'external-entity' });
  }
});

function install() {
  const done = [];
  for (const name of ['libxmljs2', 'libxmljs']) {
    const module = load(name);
    if (!module) continue;
    for (const [holder, method] of [[module, 'parseXml'], [module, 'parseXmlString'], [module, 'parseXmlAsync'], [module.Document, 'fromXml']]) {
      const watched = patch(holder, method, (original) => function guarded(...args) {
        check(args[0], args[1], `${name}.${method}`);
        return original.apply(this, args);
      }, { promise: method === 'parseXmlAsync' });
      if (watched) done.push(`${name}.${method}`);
    }
  }
  return done;
}

module.exports = { install, check };
