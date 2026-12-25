'use strict';
// multer is usually mounted per route (app.post('/avatar', upload.single('file'), handler)), after wiqa's
// own middleware, so the files do not exist yet when wiqa sees the request. This hook judges them as
// soon as multer has them, before the route handler runs. A blocked file is removed from storage, the
// handler never runs, and the request answers 403 like any other block. @koa/multer uses multer too.
const { current } = require('../context');
const { fromObjects, checkUploadAsync } = require('../upload');
const detect = require('../detect');
const { load, patch } = require('./load');
const { values } = require('../arrays');

async function judge(files, fields) {
  const inputs = current();
  if (!inputs) return;
  // the text fields sent with the files: they were not there when wiqa scanned the request
  if (fields && typeof fields === 'object') inputs.handleAll(detect.scanJson(fields));
  const uploads = fromObjects(files);
  if (!uploads.length) return;
  // the names join the request's strings, so the path guard sees "../../etc/passwd" file names
  const names = uploads.map((u) => u.filename).filter(Boolean);
  inputs.strings.push(...names);
  for (const name of names) inputs.headerValues.delete(name);
  inputs.cache.clear();
  for (const upload of uploads) {
    const finding = await checkUploadAsync(upload);
    if (finding) inputs.handle(finding); // throws in block mode
  }
}

function removeStored(storage, req, files) {
  if (!storage || typeof storage._removeFile !== 'function') return;
  const list = [];
  const visit = (node) => {
    if (Array.isArray(node)) values(node).forEach(visit);
    else if (node && typeof node === 'object' && 'fieldname' in node) list.push(node);
    else if (node && typeof node === 'object') Object.values(node).forEach(visit);
  };
  visit(files);
  for (const file of list) storage._removeFile(req, file, () => {});
}

/** Wrap Multer.prototype._makeMiddleware (multer 1.x and 2.x). */
function patchMulterClass(proto) {
  return patch(proto, '_makeMiddleware', (original) => function makeMiddleware(...args) {
    const middleware = original.apply(this, args);
    const { storage } = this;
    return function wiqaMulter(req, res, next) {
      const ctxReq = req.req || req; // @koa/multer passes ctx.req
      middleware.call(this, req, res, (error) => {
        if (error) { next(error); return; }
        const files = ctxReq.file || ctxReq.files ? [ctxReq.file, ctxReq.files].filter(Boolean) : [];
        judge(files, ctxReq.body).then(() => next(), (blocked) => {
          removeStored(storage, ctxReq, files);
          next(blocked);
        });
      });
    };
  });
}

function install() {
  const multer = load('multer');
  if (typeof multer !== 'function') return [];
  let proto = null;
  try { proto = Object.getPrototypeOf(multer({})); } catch { return []; }
  return proto && patchMulterClass(proto) ? ['multer'] : [];
}

module.exports = { install, patchMulterClass, judge };
