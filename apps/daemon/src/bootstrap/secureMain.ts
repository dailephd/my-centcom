import { existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, realpathSync, writeFileSync } from 'node:fs';
import { isAbsolute, join, normalize, sep } from 'node:path';
import type { FastifyInstance } from 'fastify';
import { createDaemonApp } from './app.js';
import { createOperationCatalog, type OperationCatalog } from '../plugins/registry/operationCatalog.js';
import { PairedAuthority } from '../projects/pairedAuthority.js';
import { DurableIntentCoordinator } from '../runs/durableIntentCoordinator.js';
import { SqliteLedger } from '../storage/sqliteLedger.js';

/**
 * Nonexecuting secure startup (B02-C). Composes the existing C03/C05/C09 owners through the single
 * createDaemonApp factory in 'secure' mode. No driver, subprocess host, fixture token or
 * environment-derived credential is involved, and nothing here can launch a process.
 */

export const SECURE_DB_FILE_NAME = 'secure-ledger.db';
export const SCRATCH_OWNER_MARKER = '.sw034-owner';
/** The only non-default data location permitted (test scratch), relative to the project root. */
export const SCRATCH_DATA_PREFIX = join('.switchyard-dev', 'cache', 'sw034-b02c');

export type SecureStartupErrorCode =
  | 'PROJECT_ROOT_INVALID'
  | 'DATA_ROOT_INVALID'
  | 'DATA_ROOT_NOT_OWNED'
  | 'PORT_INVALID'
  | 'CATALOG_INVALID'
  | 'LEDGER_OPEN_FAILED'
  | 'LISTEN_FAILED';

/** Sanitized: carries only a fixed code, never paths, tokens or driver messages. */
export class SecureStartupError extends Error {
  constructor(public readonly code: SecureStartupErrorCode) {
    super(code);
    this.name = 'SecureStartupError';
  }
}

export interface SecureDaemonOptions {
  /** Absolute canonical root of the my-centcom checkout. */
  projectRoot: string;
  /** Optional; defaults to <projectRoot>/.switchyard-data. Otherwise must be under the sw034 scratch prefix. */
  dataRoot?: string;
  /** Trusted local catalog; defaults to EMPTY (admits nothing). */
  operationCatalog?: OperationCatalog;
  /** 0 (ephemeral) .. 65535; loopback only. */
  port?: number;
  now?: () => number;
}

export interface SecureDaemon {
  port: number;
  url: string;
  app: FastifyInstance;
  /** Trusted in-process administration handle (pairing challenges, grants, revocation). Never reachable over HTTP. */
  authority: PairedAuthority;
  /** Number of uncertain runs moved to UNKNOWN before listening. */
  recovered: number;
  close: () => Promise<void>;
}

const same = (a: string, b: string): boolean => (process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b);
const trimSep = (p: string): string => p.replace(new RegExp(`\\${sep}+$`), '');

function canonicalExistingDir(p: unknown, code: SecureStartupErrorCode): string {
  if (typeof p !== 'string' || !isAbsolute(p) || p.split(/[\\/]+/).includes('..')) throw new SecureStartupError(code);
  try {
    if (lstatSync(p).isSymbolicLink()) throw new SecureStartupError(code);
    const real = trimSep(realpathSync.native(p));
    if (!same(real, trimSep(normalize(p)))) throw new SecureStartupError(code); // alias / junction / short name
    return real;
  } catch (e) {
    if (e instanceof SecureStartupError) throw e;
    throw new SecureStartupError(code);
  }
}

function verifyProjectRoot(projectRoot: unknown): string {
  const root = canonicalExistingDir(projectRoot, 'PROJECT_ROOT_INVALID');
  try {
    const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { name?: unknown };
    if (pkg.name !== 'my-centcom' || !existsSync(join(root, 'manifest.txt')) || !existsSync(join(root, '.git'))) {
      throw new SecureStartupError('PROJECT_ROOT_INVALID');
    }
  } catch {
    throw new SecureStartupError('PROJECT_ROOT_INVALID');
  }
  return root;
}

function prepareDataRoot(root: string, requested: string | undefined): string {
  const defaultData = join(root, '.switchyard-data');
  const target = requested === undefined ? defaultData : requested;
  if (typeof target !== 'string' || !isAbsolute(target) || target.split(/[\\/]+/).includes('..')) throw new SecureStartupError('DATA_ROOT_INVALID');
  const normalized = trimSep(normalize(target));
  const isDefault = same(normalized, defaultData);
  const scratchPrefix = join(root, SCRATCH_DATA_PREFIX);
  const underScratch = normalized.length > scratchPrefix.length && same(normalized.slice(0, scratchPrefix.length + 1), scratchPrefix + sep);
  if (!isDefault && !underScratch) throw new SecureStartupError('DATA_ROOT_INVALID');

  // Every existing ancestor between the project root and the data directory must be a real directory.
  const rel = normalized.slice(root.length + 1).split(sep);
  let cur = root;
  for (const part of rel) {
    cur = join(cur, part);
    if (existsSync(cur)) {
      canonicalExistingDir(cur, 'DATA_ROOT_INVALID');
    } else {
      mkdirSync(cur); // non-recursive: parents were verified one level at a time
    }
  }
  const dataDir = canonicalExistingDir(normalized, 'DATA_ROOT_INVALID');
  if (underScratch) {
    // Scratch is reusable only by its owner: an unmarked, non-empty directory is never touched.
    const marker = join(dataDir, SCRATCH_OWNER_MARKER);
    if (!existsSync(marker)) {
      if (readdirSync(dataDir).length > 0) throw new SecureStartupError('DATA_ROOT_NOT_OWNED');
      writeFileSync(marker, 'owned by SW-034 secure daemon scratch\n', { flag: 'wx' });
    }
  }
  return dataDir;
}

export async function startSecureDaemon(options: SecureDaemonOptions): Promise<SecureDaemon> {
  const root = verifyProjectRoot(options?.projectRoot);
  const dataDir = prepareDataRoot(root, options.dataRoot);
  const port = options.port === undefined ? 0 : options.port;
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new SecureStartupError('PORT_INVALID');
  let catalog: OperationCatalog;
  try {
    catalog = options.operationCatalog ?? createOperationCatalog();
    if (typeof catalog?.resolve !== 'function') throw new Error('bad catalog');
  } catch {
    throw new SecureStartupError('CATALOG_INVALID');
  }

  let ledger: SqliteLedger;
  try {
    ledger = new SqliteLedger(join(dataDir, SECURE_DB_FILE_NAME)); // reopens and migrates; never resets
  } catch {
    throw new SecureStartupError('LEDGER_OPEN_FAILED');
  }
  const now = options.now ?? Date.now;
  let app: FastifyInstance | undefined;
  try {
    const authority = new PairedAuthority({ ledger, now, resolveVerifiedOperationEffect: catalog.resolve });
    const coordinator = new DurableIntentCoordinator(ledger, now, authority);
    const recovered = coordinator.recoverOnStartup(); // exactly once, before any request is accepted
    app = createDaemonApp({ mode: 'secure', dependencies: { authority, coordinator, ledger } });
    await app.listen({ host: '127.0.0.1', port });
    const addr = app.server.address();
    const boundPort = addr && typeof addr === 'object' ? addr.port : port;
    const server = app;
    let closed = false;
    return {
      port: boundPort,
      url: `http://127.0.0.1:${boundPort}`,
      app: server,
      authority,
      recovered,
      close: async () => {
        if (closed) return;
        closed = true;
        try { await server.close(); } finally { ledger.close(); }
      },
    };
  } catch {
    try { await app?.close(); } catch { /* not listening */ }
    ledger.close();
    throw new SecureStartupError('LISTEN_FAILED');
  }
}
