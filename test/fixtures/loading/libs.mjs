// Every library imported the way an ES module app does it, with named imports where a library has them.
import cp, { execSync } from 'node:child_process';
import fs, { readFileSync } from 'node:fs';
import vm, { runInNewContext } from 'node:vm';
import sqlite, { DatabaseSync } from 'node:sqlite';
import http from 'node:http';
import ejs from 'ejs';
import handlebars from 'handlebars';
import nunjucks from 'nunjucks';
import pug from 'pug';
import lodash from 'lodash';
import jsonwebtoken from 'jsonwebtoken';
import * as jose from 'jose';
import pg, { Pool as PgPool, Client as PgClient } from 'pg';
import mysql2, { createPool } from 'mysql2';
import * as mysql2promise from 'mysql2/promise';
import { MongoClient } from 'mongodb';
import * as mongodb from 'mongodb';
import multer from 'multer';

export const mods = { cp, fs, vm, sqlite, http, ejs, handlebars, nunjucks, pug, lodash, jsonwebtoken, jose, pg, mysql2, mysql2promise, mongodb, multer };
// the names a named import gives are live bindings for built-in modules: read at the call
export const named = {
  get execSync() { return execSync; }, get readFileSync() { return readFileSync; }, get runInNewContext() { return runInNewContext; },
  get DatabaseSync() { return DatabaseSync; }, get PgPool() { return PgPool; }, get PgClient() { return PgClient; },
  get mysqlPool() { return createPool; }, get MongoClient() { return MongoClient; },
};
