'use strict';
// Uploaded files: a file that is not what it claims to be, or that would run code when opened (a disguised
// page or program, script in an SVG or HTML file, server code). The judging is in the Rust engine
// (wiqa-engine/src/upload.rs), piece by piece, so a file of any size is read whole in constant memory.
// This module finds the files: in what the app's upload library produced (multer, express-fileupload,
// formidable, koa-body, @fastify/multipart), in a FormData, or in the request's own bytes as they arrive.
const fs = require('node:fs');
const { Scan } = require('./engine');

// captured before the path guard patches fs: reading an upload's content is wiqa's own access
const { openSync, readSync, closeSync } = fs;
const openFile = fs.promises.open.bind(fs.promises);

const DEFAULT_MAX_UPLOAD = 20_000_000;
const READ_PIECE = 262_144;

const newScan = ({ field, filename, contentType }) => new Scan(['file', field || 'file', filename || '', contentType || '']);
const findingOf = (field, detail) => ({ kind: 'malicious-upload', location: `upload.${field || 'file'}`, detail });
/** The finding among the engine's answers, or null. */
const verdict = (events) => {
  const hit = events.find(([type]) => type === 'finding');
  return hit ? findingOf(hit[1], hit[2]) : null;
};

/** Judges a file from pieces of it. */
function judgePieces(upload, pieces) {
  const scan = newScan(upload);
  try {
    for (const piece of pieces) {
      const finding = verdict(scan.push(piece));
      if (finding) return finding;
    }
    return verdict(scan.finish());
  } finally { scan.close(); }
}

function* piecesOnDisk(file) {
  let fd;
  try { fd = openSync(file, 'r'); } catch { return; } // moved or removed by the app: nothing to judge
  try {
    const buffer = Buffer.allocUnsafe(READ_PIECE);
    for (let read = readSync(fd, buffer, 0, READ_PIECE, null); read > 0; read = readSync(fd, buffer, 0, READ_PIECE, null)) {
      yield buffer.subarray(0, read);
    }
  } finally { closeSync(fd); }
}

/** upload: {field, filename, contentType} with the content in `head` (a Buffer) or on disk at `path`. */
function checkUpload(upload) {
  return judgePieces(upload, upload.path ? piecesOnDisk(upload.path) : [upload.head || Buffer.alloc(0)]);
}

const checkUploads = (uploads) => uploads.map(checkUpload).filter(Boolean);

/** checkUpload that lets other requests run while a big file is read from disk. */
async function checkUploadAsync(upload) {
  if (!upload.path) return checkUpload(upload);
  let file;
  try { file = await openFile(upload.path, 'r'); } catch { return null; }
  const scan = newScan(upload);
  try {
    const buffer = Buffer.allocUnsafe(READ_PIECE);
    for (;;) {
      const { bytesRead } = await file.read(buffer, 0, READ_PIECE, null);
      if (!bytesRead) return verdict(scan.finish());
      const finding = verdict(scan.push(buffer.subarray(0, bytesRead)));
      if (finding) return finding;
    }
  } finally {
    scan.close();
    await file.close();
  }
}

/** One file object from any common Node upload library, or null when it is not one. */
function normalize(file, fieldHint) {
  if (!file || typeof file !== 'object') return null;
  const filename = file.originalname ?? file.originalFilename ?? file.filename ?? file.name;
  if (typeof filename !== 'string') return null;
  const field = file.fieldname ?? file.fieldName ?? fieldHint ?? '';
  const contentType = file.mimetype ?? file.mimeType ?? file.type ?? '';
  const onDisk = file.path ?? file.filepath ?? file.tempFilePath;
  // express-fileupload with useTempFiles leaves an empty buffer beside the path
  const inMemory = [file.buffer, file.data, file._buf].find((b) => Buffer.isBuffer(b) && (b.length || !onDisk));
  if (inMemory) return { field, filename, contentType, head: inMemory };
  return typeof onDisk === 'string' && onDisk ? { field, filename, contentType, path: onDisk } : null;
}

/** Files from req.file / req.files / ctx.request.files / a parsed body, in any of their shapes. */
function fromObjects(...sources) {
  const uploads = [];
  const visit = (node, fieldHint, depth) => {
    if (!node || depth > 3) return;
    if (Array.isArray(node)) { Object.values(node).forEach((item) => visit(item, fieldHint, depth + 1)); return; }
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
      const head = Buffer.from(await value.arrayBuffer());
      uploads.push({ field: name, filename: value.name || '', contentType: value.type || '', head });
    }
  }
  return [formPairs, uploads];
}

module.exports = {
  DEFAULT_MAX_UPLOAD, checkUpload, checkUploads, checkUploadAsync, fromObjects, fromFormData, normalize, newScan, verdict, findingOf,
};
