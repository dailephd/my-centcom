import Fastify, { FastifyInstance } from 'fastify';
import {
  M03_HTTP_BODY_LIMIT_BYTES,
  M03Dependencies,
  registerDispatchRoutes,
} from '../transports/http/dispatch.js';

export { M03Dependencies };

/**
 * Creates the production-intended M03 Fastify composition root.
 * Invariant: Does not start listening or spawn subprocesses upon creation.
 */
export function createM03App(
  dependencies: M03Dependencies
): FastifyInstance {
  const app = Fastify({
    logger: false,
    bodyLimit: M03_HTTP_BODY_LIMIT_BYTES,
  });

  registerDispatchRoutes(app, dependencies);

  return app;
}
