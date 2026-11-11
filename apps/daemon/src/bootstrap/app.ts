import Fastify, { FastifyInstance } from 'fastify';
import {
  M03_HTTP_BODY_LIMIT_BYTES,
  M03Dependencies,
  registerDispatchRoutes,
} from '../transports/http/dispatch.js';
import {
  SECURE_HTTP_BODY_LIMIT_BYTES,
  SecureDependencies,
  registerSecureRoutes,
} from '../transports/http/secureRoutes.js';

export { M03Dependencies, SecureDependencies };

export type DaemonAppOptions =
  | { mode: 'fixture'; dependencies: M03Dependencies }
  | { mode: 'secure'; dependencies: SecureDependencies };

/**
 * Single Fastify composition root with discriminated modes.
 * - fixture: the M03/M04 fixture routes only (fixture token, fake driver).
 * - secure: paired-loopback routes only; fixture endpoints are never registered.
 * Invariant: Does not start listening or spawn subprocesses upon creation.
 */
export function createDaemonApp(options: DaemonAppOptions): FastifyInstance {
  if (options.mode === 'secure') {
    const app = Fastify({ logger: false, bodyLimit: SECURE_HTTP_BODY_LIMIT_BYTES, routerOptions: { maxParamLength: 128 } });
    registerSecureRoutes(app, options.dependencies);
    return app;
  }
  const app = Fastify({
    logger: false,
    bodyLimit: M03_HTTP_BODY_LIMIT_BYTES,
  });
  registerDispatchRoutes(app, options.dependencies);
  return app;
}

/** Backward-compatible fixture factory (unchanged behavior). */
export function createM03App(
  dependencies: M03Dependencies
): FastifyInstance {
  return createDaemonApp({ mode: 'fixture', dependencies });
}
