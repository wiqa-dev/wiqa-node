'use strict';
// Uploaded files: a file that is not what it claims to be, or that would run code when opened.
// Judged by content, not by name alone. A finding needs one of:
//   * disguised: the name or declared type says image, PDF, audio, video or text, but the content is a
//     web page with script, a program (MZ/ELF) or holds PHP code ("avatar.jpg" that is really a page).
//   * active-svg: an SVG with <script>, an on...= handler, javascript: links or <foreignObject>.
//   * active-html: an HTML file with script in it.
//   * server-script: a .php/.phtml/.phar/.asp/.aspx/.jsp file with server code, or .htaccess/web.config.
// A real photo, a PDF, a PNG renamed .jpg, a CSV, a Word file, plain text and plain SVG drawings pass.
// Files are read from what the app's upload library produced (multer, express-fileupload, formidable,
// koa-body, @fastify/multipart) or, for fetch handlers, from request.formData().
const fs = require('node:fs');

// captured before the path guard patches fs: reading an upload's content is wiqa's own access
const { fstatSync, openSync, readSync, closeSync } = fs;

const DEFAULT_MAX_UPLOAD = 20_000_000;
const MAX_INSPECTED = 100_000_000; // of one file the app's upload library already accepted
const SNIFF_BYTES = 64_000; // only for a stream still arriving (@fastify/multipart): its start is all there is to judge

const IMAGE = new Set(['jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'ico', 'tif', 'tiff', 'heic', 'avif']);
const DOCUMENT = new Set(['pdf', 'txt', 'csv', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'odt', 'ods', 'rtf']);
const MEDIA = new Set(['mp3', 'mp4', 'm4a', 'wav', 'ogg', 'webm', 'mov', 'avi', 'mkv', 'aac', 'flac']);
const PASSIVE_TYPES = ['image/', 'audio/', 'video/', 'application/pdf', 'text/plain', 'text/csv'];
const SERVER_SCRIPT_EXT = new Set(['php', 'php3', 'php4', 'php5', 'php7', 'phtml', 'phar', 'pht', 'asp', 'aspx',
  'ashx', 'asmx', 'jsp', 'jspx', 'cgi']);
const SERVER_CONFIG = new Set(['.htaccess', 'web.config', '.user.ini']);

const SERVER_CODE = /<\?(?!xml\b)|<%|<jsp:/i;
const MARKUP_START = /^\s*(?:<!doctype\s+html|<html|<script|<svg|<\?xml|<iframe|<body|<head|<meta|<object|<embed)/i;
// Elements that run or embed code wherever they appear (x:script covers an XHTML namespace inside XML).
const ACTIVE_ELEMENT = /<(?:[a-z][\w-]*:)?(?:script|iframe|object|embed|foreignobject)\b/i;
const SCRIPT_IN_IMAGE = /<script[\s>]/i; // a GIF89a/<script> polyglot runs if the file is ever sniffed as HTML
const LINK_ATTRIBUTE = /^(?:xlink:)?(?:href|src|action|formaction|values|to|from|by)$/;
// What the tag reader looks for, as text anywhere: rules most files out, and decides the huge ones, so padding
// in front of the script hides nothing and a crafted file cannot keep the reader busy.
const MAY_RUN = /[\s/"']on(?!(?:e|es|ce|ly|to|going|ward)\b)[a-z]+\s*=|j\s*a\s*v\s*a\s*s\s*c\s*r\s*i\s*p\s*t\s*:|attributename\s*=\s*["']?\s*(?:on|&)|=\s*["']?\s*&|(?:href|src|action|values|to|from|by)\s*=\s*["']?[^>"'=]{0,160}&(?:#|colon|tab|newline)/i;
const READER_CHARS = 1_000_000;
const LINK_CHARS = 160; // "javascript:" with every letter written as &#x0000006a;
const ENTITY = /&#x0*([0-9a-f]{1,6});?|&#0*(\d{1,7});?|&(colon|tab|newline);/gi;
const NAMED = { colon: ':', tab: '\t', newline: '\n' };
const unescape = (value) => value.replace(ENTITY, (all, hex, dec, name) => {
  if (name) return NAMED[name.toLowerCase()];
  const code = hex ? parseInt(hex, 16) : Number(dec);
  return code <= 0x10ffff ? String.fromCodePoint(code) : all;
});
const SPACE = /\s/;
const NAME_CHAR = /[\w:.-]/;

/**
 * True when markup carries script: an active element, an on* handler, a javascript: link target, or SVG
 * animation that sets one (<set attributeName="onmouseover">). One pass over the text with a small tag
 * reader, so a crafted file cannot make it slow (the old regex took seconds on "<a<a<a...").
 * "javascript:" as plain text (a drawing's title) is not script.
 */
function activeMarkup(t) {
  if (ACTIVE_ELEMENT.test(t)) return true;
  if (!MAY_RUN.test(t)) return false;
  if (t.length > READER_CHARS) return true;
  const n = t.length;
  const skipSpace = (k) => { while (k < n && SPACE.test(t[k])) k += 1; return k; };
  let i = t.indexOf('<');
  while (i !== -1 && i < n) {
    if (!/[a-z]/i.test(t[i + 1] || '')) { i = t.indexOf('<', i + 1); continue; }
    let j = i + 1;
    while (j < n && NAME_CHAR.test(t[j])) j += 1;
    let quote = '';
    while (j < n) {
      const c = t[j];
      if (quote) { if (c === quote) quote = ''; j += 1; continue; }
      if (c === '>') break;
      if (c === '"' || c === "'") { quote = c; j += 1; continue; }
      if (!SPACE.test(c) && c !== '/') { j += 1; continue; }
      const start = skipSpace(j + 1);
      let k = start;
      while (k < n && NAME_CHAR.test(t[k])) k += 1;
      const name = t.slice(start, k).toLowerCase();
      const eq = skipSpace(k);
      if (name && t[eq] === '=') {
        let v = skipSpace(eq + 1);
        if (t[v] === '"' || t[v] === "'") v += 1;
        const value = unescape(t.slice(v, v + LINK_CHARS)).replace(/\s+/g, '').toLowerCase();
        if (/^on[a-z]+$/.test(name)) return true;
        if (LINK_ATTRIBUTE.test(name) && /^(?:javascript:|&(?!(?:amp|quot|apos|lt|gt);))/.test(value)) return true; // "&x;": the file's own entity
        if (name === 'attributename' && /^on[a-z]/.test(value)) return true;
      }
      j = k > j + 1 ? k : j + 1;
    }
    i = j < n ? t.indexOf('<', j) : -1;
  }
  return false;
}
const PHP_IN_BINARY = /<\?php(?:\s|$)/i; // PHP needs the space; never there by chance in a photo

// latin1 keeps one character per byte, so binary content can be searched like the Python bytes regexes
// (except UTF-16 markup, which browsers read and a byte search would not)
function text(head) {
  if (head[0] === 0xff && head[1] === 0xfe) return head.toString('utf16le');
  if (head[0] === 0xfe && head[1] === 0xff) return Buffer.from(head.subarray(0, head.length & ~1)).swap16().toString('utf16le');
  return head.toString('latin1');
}
const basename = (name) => String(name).replaceAll('\\', '/').split('/').pop().toLowerCase().replace(/[. ]+$/, '');
const extension = (name) => {
  const base = basename(name);
  return base.includes('.') ? base.split('.').pop() : '';
};

function disguised(head, ext) {
  const t = text(head);
  if (PHP_IN_BINARY.test(t)) return true; // PHP hidden in a picture: runs if the server ever includes it
  if (MARKUP_START.test(t.slice(0, 2048).replace(/^\u00ef\u00bb\u00bf/, '')) && activeMarkup(t)) return true;
  if (IMAGE.has(ext) && SCRIPT_IN_IMAGE.test(t)) return true;
  const program = head.subarray(0, 2).equals(Buffer.from('MZ')) || head.subarray(0, 4).equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46]));
  return (IMAGE.has(ext) || MEDIA.has(ext) || ext === 'pdf') && program;
}

/** upload: {field, filename, contentType, head: Buffer}: the content, or its start for a stream still arriving. */
function checkUpload(upload) {
  const location = `upload.${upload.field || 'file'}`;
  const ext = extension(upload.filename);
  const type = String(upload.contentType || '').toLowerCase();
  const head = upload.head || Buffer.alloc(0);
  const hit = (detail) => ({ kind: 'malicious-upload', location, detail });
  if (SERVER_CONFIG.has(basename(upload.filename))) return hit('server-config');
  if (SERVER_SCRIPT_EXT.has(ext) && SERVER_CODE.test(text(head))) return hit('server-script');
  if (ext === 'svg' || type.includes('svg')) return activeMarkup(text(head)) ? hit('active-svg') : null;
  if (['html', 'htm', 'xhtml', 'shtml', 'xml', 'xsl', 'xslt'].includes(ext) || /text\/html|^(?:application|text)\/(?:xhtml\+)?xml/.test(type)) {
    return activeMarkup(text(head)) ? hit('active-html') : null;
  }
  const claimsPassive = IMAGE.has(ext) || DOCUMENT.has(ext) || MEDIA.has(ext) || PASSIVE_TYPES.some((p) => type.startsWith(p));
  return claimsPassive && disguised(head, ext) ? hit('disguised') : null;
}

const checkUploads = (uploads) => uploads.map(checkUpload).filter(Boolean);

function headFromDisk(file) {
  let fd;
  try {
    fd = openSync(file, 'r');
    const buffer = Buffer.allocUnsafe(Math.min(fstatSync(fd).size, MAX_INSPECTED));
    const read = readSync(fd, buffer, 0, buffer.length, 0);
    return buffer.subarray(0, read);
  } catch {
    return null; // moved or removed by the app: nothing to judge
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

/** One file object from any common Node upload library, or null when it is not one. */
function normalize(file, fieldHint) {
  if (!file || typeof file !== 'object') return null;
  const filename = file.originalname ?? file.originalFilename ?? file.filename ?? file.name;
  if (typeof filename !== 'string') return null;
  const field = file.fieldname ?? file.fieldName ?? fieldHint ?? '';
  const contentType = file.mimetype ?? file.mimeType ?? file.type ?? '';
  let head = null;
  const inMemory = file.buffer ?? file.data ?? file._buf;
  if (Buffer.isBuffer(inMemory)) head = inMemory.subarray(0, MAX_INSPECTED);
  else {
    const onDisk = file.path ?? file.filepath ?? file.tempFilePath;
    if (typeof onDisk === 'string' && onDisk) head = headFromDisk(onDisk);
  }
  return head ? { field, filename, contentType, head } : null;
}

/** Files from req.file / req.files / ctx.request.files / a parsed body, in any of their shapes. */
function fromObjects(...sources) {
  const uploads = [];
  const visit = (node, fieldHint, depth) => {
    if (!node || depth > 3) return;
    if (Array.isArray(node)) { node.forEach((item) => visit(item, fieldHint, depth + 1)); return; }
    const one = normalize(node, fieldHint);
    if (one) { uploads.push(one); return; }
    if (typeof node === 'object' && !Buffer.isBuffer(node)) {
      for (const [key, value] of Object.entries(node)) {
        if (value && typeof value === 'object') visit(value, key, depth + 1);
      }
    }
  };
  for (const source of sources) visit(source, undefined, 0);
  return uploads;
}

/** For fetch handlers: [formPairs, uploads] from a FormData. */
async function fromFormData(form) {
  const formPairs = [];
  const uploads = [];
  for (const [name, value] of form.entries()) {
    if (typeof value === 'string') formPairs.push([name, value]);
    else if (value && typeof value.arrayBuffer === 'function') {
      const head = Buffer.from(await value.slice(0, MAX_INSPECTED).arrayBuffer());
      uploads.push({ field: name, filename: value.name || '', contentType: value.type || '', head });
    }
  }
  return [formPairs, uploads];
}

module.exports = { DEFAULT_MAX_UPLOAD, SNIFF_BYTES, checkUpload, checkUploads, fromObjects, fromFormData, normalize };
