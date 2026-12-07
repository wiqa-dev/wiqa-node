'use strict';
// The test app mounted on each framework, with wiqa in front. start(name, options) -> {url, close}.
require('reflect-metadata');
const http = require('node:http');
const wiqa = require('..');
const app = require('./app');

const listen = (server) => new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));
const wrap = (server) => {
  const { port } = server.address();
  app.state.port = port;
  return { url: `http://127.0.0.1:${port}`, close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(r); }) };
};
const queryOf = (url) => Object.fromEntries(new URL(url, 'http://x').searchParams);

const starters = {
  async express(options) {
    const express = require('express');
    const a = express();
    a.use(express.json());
    a.use(express.urlencoded({ extended: true }));
    a.use(wiqa.express(options));
    for (const key of Object.keys(app.routes)) {
      const [method, route] = key.split(' ');
      a[method.toLowerCase()](route, async (req, res) => res.json({ ok: await app.handle(method, route, req.query, req.body) }));
    }
    return wrap(await listen(http.createServer(a)));
  },

  async fastify(options) {
    const f = require('fastify')({ logger: false });
    await f.register(wiqa.fastify(options));
    for (const key of Object.keys(app.routes)) {
      const [method, route] = key.split(' ');
      f.route({ method, url: route, handler: async (req) => ({ ok: await app.handle(method, route, req.query, req.body) }) });
    }
    await f.listen({ port: 0, host: '127.0.0.1' });
    return wrap(f.server);
  },

  async koa(options) {
    const Koa = require('koa');
    const { bodyParser } = require('@koa/bodyparser');
    const k = new Koa();
    k.silent = true;
    k.use(bodyParser());
    k.use(wiqa.koa(options));
    k.use(async (ctx) => {
      if (!app.routes[`${ctx.method} ${ctx.path}`]) { ctx.status = 404; return; }
      ctx.body = { ok: await app.handle(ctx.method, ctx.path, ctx.query, ctx.request.body) };
    });
    return wrap(await listen(http.createServer(k.callback())));
  },

  async hono(options) {
    const { Hono } = require('hono');
    const { serve } = require('@hono/node-server');
    const h = new Hono();
    h.use(wiqa.hono(options));
    for (const key of Object.keys(app.routes)) {
      const [method, route] = key.split(' ');
      h.on(method, route, async (c) => {
        const body = method === 'POST' ? await c.req.json() : {};
        return c.json({ ok: await app.handle(method, route, c.req.query(), body) });
      });
    }
    h.onError((error, c) => c.json({ error: error.message }, 500));
    const server = await new Promise((resolve) => { const s = serve({ fetch: h.fetch, port: 0, hostname: '127.0.0.1' }, () => resolve(s)); });
    return wrap(server);
  },

  async fetch(options) { // a bare (Request) => Response handler, as in Next.js route handlers
    const { serve } = require('@hono/node-server');
    const handler = wiqa.fetch(async (request) => {
      const url = new URL(request.url);
      const body = request.method === 'POST' ? await request.json() : {};
      try {
        return Response.json({ ok: await app.handle(request.method, url.pathname, Object.fromEntries(url.searchParams), body) });
      } catch (error) {
        return Response.json({ error: error.message }, { status: 500 });
      }
    }, options);
    const server = await new Promise((resolve) => { const s = serve({ fetch: handler, port: 0, hostname: '127.0.0.1' }, () => resolve(s)); });
    return wrap(server);
  },

  async http(options) { // plain Node http; body is not read by wiqa here
    const handler = wiqa.http(async (req, res) => {
      let value;
      try { value = await app.handle(req.method, req.url.split('?')[0], queryOf(req.url), {}); } catch (error) {
        res.writeHead(500, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: error.message }));
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: value }));
    }, options);
    return wrap(await listen(http.createServer(handler)));
  },

  async nest(options) {
    const { NestFactory } = require('@nestjs/core');
    const { Module, Controller, Get, Post, Query, Body } = require('@nestjs/common');
    class AppController {}
    const proto = AppController.prototype;
    for (const key of Object.keys(app.routes)) {
      const [method, route] = key.split(' ');
      const name = `r_${route.slice(1)}`;
      proto[name] = async function handler(query, body) { return { ok: await app.handle(method, route, query, body) }; };
      const descriptor = Object.getOwnPropertyDescriptor(proto, name);
      (method === 'GET' ? Get : Post)(route.slice(1))(proto, name, descriptor);
      Query()(proto, name, 0);
      Body()(proto, name, 1);
    }
    Controller()(AppController);
    class AppModule {}
    Module({ imports: [wiqa.nestModule(options)], controllers: [AppController] })(AppModule);
    const nest = await NestFactory.create(AppModule, { logger: false });
    await nest.listen(0, '127.0.0.1');
    const server = nest.getHttpServer();
    const handle = wrap(server);
    return { ...handle, close: () => nest.close() };
  },
};

const FRAMEWORKS = Object.keys(starters);
const start = (name, options) => starters[name](options);

module.exports = { start, FRAMEWORKS };
