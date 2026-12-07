'use strict';
// Helpers the adapters share: reading a URL, and taking over a Node response once a call was blocked.

function splitUrl(url = '/') {
  const at = url.indexOf('?');
  const path = at === -1 ? url : url.slice(0, at);
  const queryPairs = at === -1 ? [] : [...new URLSearchParams(url.slice(at + 1))];
  return { path, queryPairs };
}

function sendNode(res, response) {
  res.writeHead(response.status, response.headers);
  res.end(response.body);
}

/**
 * Once a hook blocked a call in this request, whatever the app sends (its 500 page, or a 200 after it
 * caught the error) is replaced by the 403. Nothing changes if the response had already started.
 */
function guardResponse(res, engine, state) {
  const { writeHead, write, end } = res;
  let replacement = null;
  const take = (self) => {
    replacement = engine.blockedResponse(state.inputs.blocked, state.ref);
    for (const name of self.getHeaderNames()) self.removeHeader(name);
    writeHead.call(self, replacement.status, replacement.headers);
  };
  const blockedNow = (self) => state.inputs.blocked && !self.headersSent && !replacement;
  res.writeHead = function guardedWriteHead(...args) {
    if (blockedNow(this)) { take(this); return this; }
    if (replacement) return this;
    return writeHead.apply(this, args);
  };
  res.write = function guardedWrite(...args) {
    if (blockedNow(this)) take(this);
    if (replacement) return true;
    return write.apply(this, args);
  };
  res.end = function guardedEnd(...args) {
    if (blockedNow(this)) take(this);
    if (replacement) return end.call(this, replacement.body);
    return end.apply(this, args);
  };
}

module.exports = { splitUrl, sendNode, guardResponse };
