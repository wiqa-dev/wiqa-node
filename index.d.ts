export type Mode = 'monitor' | 'block';

export interface Finding {
  kind: string;      // 'sql-injection' | 'nosql-injection' | 'command-injection' | 'path-traversal' | 'ssrf' | ...
  location: string;  // 'sql.sqlite', 'query.q', 'mongo.users.findOne', 'outbound', ...
  detail: string;    // class of the payload, never the raw value
}

export interface Options {
  mode?: Mode;
  logger?: { warn(line: string): void; error(line: string): void };
  onFinding?: (finding: Finding, path: string) => void;
  guardQueries?: boolean;
  blockMessage?: string;
  banAfter?: number;
  banMinutes?: number;
  banMessage?: string;
  clientIpHeader?: string;
  trustedProxies?: number;
  eventsFile?: string;
  /** Bans are written here: they survive a restart and hold in every process that uses the same file. */
  bansFile?: string;
  maxBody?: number;   // bytes of request body wiqa reads itself (http and fetch adapters)
  loginLimit?: number;
  loginMinutes?: number;
  hideErrors?: boolean;
  maxUpload?: number;
  crossSite?: 'off' | 'log' | 'block';
  trustedOrigins?: string[];
  redirectHosts?: string[];
  massAssignment?: 'off' | 'log' | 'block';
  /** Internal services users may name, exactly: ['10.0.0.5:9100']. A URL to one is still judged. */
  internalHosts?: string[];
  /** Body fields that hold HTML on purpose, by path: {'/admin/posts': ['content']}. Skips the XSS check only. */
  htmlFields?: Record<string, string[]>;
  /** Paths where Wiqa only logs: everything ('monitor') or the named checks. '*' is one part of the path. */
  paths?: Record<string, 'monitor' | string[]>;
  /** Paths with a secret in them, for the log: what stands in the place of '*' is written as ***. ['/share/*'] */
  hidePaths?: string[];
}

export interface Upload {
  field: string;
  filename: string;
  contentType: string;
  head?: Buffer; // the content
  path?: string; // or where it is on disk
}

export class WiqaBlocked extends Error {
  finding: Finding;
  status: 403;
  statusCode: 403;
}

export function express(options?: Options): (req: any, res: any, next: (err?: unknown) => void) => void;
export function fastify(options?: Options): (instance: any, opts: any, done: () => void) => void;
export function koa(options?: Options): (ctx: any, next: () => Promise<unknown>) => Promise<void>;
export function hono(options?: Options): (c: any, next: () => Promise<void>) => Promise<Response | void>;
export function fetch<A extends unknown[]>(handler: (request: Request, ...rest: A) => Response | Promise<Response>, options?: Options & { peer?: (request: Request, ...rest: A) => string | null }): (request: Request, ...rest: A) => Promise<Response>;
export function http(handler: (req: any, res: any) => unknown, options?: Options): (req: any, res: any) => void;
export function nestModule(options?: Options): new () => unknown;

export function installGuards(): string[];
export function explain(finding: Finding): { ar: string; en: string; fix_ar: string };
export function scanQuery(pairs: [string, string][]): Finding[];
export function scanForm(pairs: [string, string][]): Finding[];
export function scanJson(body: unknown): Finding[];
export function regexRisk(value: string): boolean;
export function xssRisk(value: string): boolean;
export function patchCollectionClass(cls: Function): boolean;
export function setUser(userId: unknown, options?: { also?: unknown[]; admin?: boolean }): void;
export function ownedBy(target: string | Function, field?: string, options?: { sharedIf?: (record: any) => boolean; monitor?: boolean; /** target is a SQL table queried by hand */ sql?: boolean }): void;
/** Wrap a PrismaClient once: user-sent filter operators and ownedBy('Model') rules are then checked. */
export function prisma<T>(client: T): T;
export function clearOwnershipRules(): void;
export function checkUpload(upload: Upload): Finding | null;
export const MODES: Mode[];
