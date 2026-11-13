import Fastify, { FastifyInstance } from 'fastify';
import { GATEWAY_LIMITS } from '@my-centcom/contracts';
import { registerGatewayRoutes } from '../transports/http/gatewayRoutes.js';
import type { GatewayDependencies } from '../transports/mcp/gatewayServer.js';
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
  | { mode: 'secure'; dependencies: SecureDependencies }
  | { mode: 'gateway'; dependencies: GatewayDependencies };

/**
 * Single Fastify composition root with discriminated modes.
 * - fixture: the M03/M04 fixture routes only (fixture token, fake driver).
 * - secure: paired-loopback routes only; fixture endpoints are never registered.
 * Invariant: Does not start listening or spawn subprocesses upon creation.
 */
export function createDaemonApp(options: DaemonAppOptions): FastifyInstance {
  if (options.mode === 'gateway') {
    const app = Fastify({ logger: false, bodyLimit: GATEWAY_LIMITS.requestBytes, requestTimeout: 10000, routerOptions: { maxParamLength: 128 } });
    registerGatewayRoutes(app, options.dependencies);
    return app;
  }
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
