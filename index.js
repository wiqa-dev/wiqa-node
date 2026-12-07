'use strict';
// Wiqa (وِقاء) for Node: in-app protection against SQL, NoSQL and command injection, path traversal,
// SSRF, ReDoS and XSS. The checks run in the Rust engine (WebAssembly); this package hooks the calls.
const { Engine, installGuards, MODES } = require('./lib/core');
const { WiqaBlocked } = require('./lib/context');
const { explain } = require('./lib/messages');
const detect = require('./lib/detect');
const mongo = require('./lib/guards/mongo');
const { express, fastify, koa, http } = require('./lib/adapters/node');
const { fetch, hono } = require('./lib/adapters/fetch');

// Hook as early as possible: an app that does `const { execSync } = require('child_process')` after
// requiring wiqa gets the guarded function. Hooks do nothing outside a request wiqa is watching.
if (process.env.WIQA_GUARDS !== 'off') installGuards();

/**
 * NestJS module: imports: [wiqa.nestModule({ mode: 'block' })]. Runs as Nest middleware, after Nest
 * parsed the body (app.use() would run before it). On Nest + Fastify use app.register(wiqa.fastify()).
 */
function nestModule(options = {}) {
  const { Module } = require('./lib/guards/load').load('@nestjs/common');
  const middleware = express(options);
  class WiqaModule {
    configure(consumer) { consumer.apply(middleware).forRoutes('*'); }
  }
  Module({})(WiqaModule);
  WiqaModule.engine = middleware.engine;
  return WiqaModule;
}

module.exports = {
  express, fastify, koa, hono, fetch, http,
  nestModule,
  Engine, WiqaBlocked, MODES, installGuards, explain,
  scanQuery: detect.scanQuery, scanJson: detect.scanJson, scanForm: detect.scanForm,
  regexRisk: detect.regexRisk, xssRisk: detect.xssRisk,
  patchCollectionClass: mongo.patchCollectionClass, checkMongo: mongo.check,
};
