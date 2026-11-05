import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import {
  PairCompleteRequestV1Schema,
  ApproveRunRequestV1Schema,
  CancelPendingRunRequestV1Schema,
  RunDecisionResponseV1Schema,
  PairCompleteResponseV1Schema,
  PrepareIntentRequestV1Schema,
  PrepareIntentResponseV1Schema,
  RunStatusResponseV1Schema,
  RunStatusReadRequestV1Schema,
  SCHEMA_VERSION_V1,
} from '@my-centcom/contracts';
import { PairedAuthority } from '../../projects/pairedAuthority.js';
import { DurableIntentCoordinator, IdempotencyConflictError } from '../../runs/durableIntentCoordinator.js';
import type { SqliteLedger } from '../../storage/sqliteLedger.js';

/** Secure-mode body limit (bytes). */
export const SECURE_HTTP_BODY_LIMIT_BYTES = 65536;

/** Deliberately narrow: no driver, executor, shell command or process host is accepted. */
export interface SecureDependencies {
  authority: PairedAuthority;
  coordinator: DurableIntentCoordinator;
  ledger: SqliteLedger;
}

const BEARER = /^Bearer ([A-Za-z0-9_-]{1,512})$/;

function fail(reply: FastifyReply, status: number, code: string) {
  return reply.code(status).header('cache-control', 'no-store').send({ error: { code } });
}

function originOf(req: FastifyRequest): string | undefined {
  const o = req.headers.origin;
  return typeof o === 'string' ? o : undefined;
}

function bearerOf(req: FastifyRequest): string | undefined {
  const h = req.headers.authorization;
  if (typeof h !== 'string') return undefined;
  const m = BEARER.exec(h);
  return m ? m[1] : undefined;
}

/** Echo only an exact, already-known extension origin; never '*' and never a reflected foreign origin. */
function allowOrigin(reply: FastifyReply, origin: string): void {
  reply
    .header('access-control-allow-origin', origin)
    .header('vary', 'Origin');
}

export function registerSecureRoutes(app: FastifyInstance, deps: SecureDependencies): void {
  const { authority, coordinator } = deps;

  app.setErrorHandler((err, _req, reply) => {
    const status = (err as { statusCode?: number }).statusCode;
    if (status === 413) return fail(reply, 413, 'PAYLOAD_TOO_LARGE');
    if (status === 400 || status === 415) return fail(reply, 400, 'MALFORMED_REQUEST');
    return fail(reply, 500, 'INTERNAL_ERROR');
  });
  app.setNotFoundHandler((_req, reply) => fail(reply, 404, 'NOT_FOUND'));

  app.get('/health', async (_req, reply) => reply.header('cache-control', 'no-store').send({ status: 'ok' }));

  for (const path of ['/v1/pairing/complete', '/v1/runs/prepare', '/v1/runs/:runId', '/v1/runs/:runId/status', '/v1/runs/:runId/approve', '/v1/runs/:runId/cancel']) {
    app.options(path, async (req, reply) => {
      const origin = originOf(req);
      // Pairing state must not be observable: every well-formed extension origin gets the identical
      // preflight answer whether or not it is paired. Real requests still need exact Origin and bearer.
      if (!PairedAuthority.isValidExtensionOrigin(origin)) return fail(reply, 403, 'ORIGIN_DENIED');
      allowOrigin(reply, origin);
      return reply
        .code(204)
        .header('access-control-allow-methods', path === '/v1/runs/:runId' ? 'GET' : 'POST')
        .header('access-control-allow-headers', 'authorization, content-type')
        .header('access-control-max-age', '60')
        .send();
    });
  }

  app.post('/v1/pairing/complete', async (req, reply) => {
    const origin = originOf(req);
    if (!PairedAuthority.isValidExtensionOrigin(origin)) return fail(reply, 403, 'ORIGIN_DENIED');
    const body = PairCompleteRequestV1Schema.safeParse(req.body);
    if (!body.success) return fail(reply, 400, 'VALIDATION_FAILED');
    const res = authority.completePairing(body.data.challengeId, body.data.code, origin);
    if (!res.ok) return fail(reply, 403, 'PAIRING_DENIED');
    allowOrigin(reply, origin);
    return reply.code(200).header('cache-control', 'no-store').send(
      PairCompleteResponseV1Schema.parse({
        schemaVersion: SCHEMA_VERSION_V1,
        principalId: res.principalId,
        bearerToken: res.bearerToken,
        pairedOrigin: res.pairedOrigin,
        expiresAt: res.expiresAt,
      })
    );
  });

  function authenticate(req: FastifyRequest, reply: FastifyReply) {
    const auth = authority.authenticate(bearerOf(req), originOf(req));
    if (!auth.ok) {
      fail(reply, auth.reason === 'ORIGIN_DENIED' ? 403 : 401, auth.reason === 'ORIGIN_DENIED' ? 'ORIGIN_DENIED' : 'UNAUTHENTICATED');
      return undefined;
    }
    allowOrigin(reply, auth.principal.origin);
    return auth.principal;
  }

  app.post('/v1/runs/prepare', async (req, reply) => {
    const principal = authenticate(req, reply);
    if (!principal) return reply;
    const body = PrepareIntentRequestV1Schema.safeParse(req.body);
    if (!body.success) return fail(reply, 400, 'VALIDATION_FAILED');
    const r = body.data;
    if (!authority.authorize(principal.principalId, r.projectId, r.pluginId, r.operationId)) {
      return fail(reply, 403, 'GRANT_DENIED');
    }
    try {
      const out = coordinator.prepareIntent(principal.principalId, r);
      return reply.code(out.duplicate ? 200 : 202).header('cache-control', 'no-store').send(
        PrepareIntentResponseV1Schema.parse({
          schemaVersion: SCHEMA_VERSION_V1,
          requestId: r.requestId,
          runId: out.runId,
          lifecycleState: 'AWAITING_USER_APPROVAL',
          duplicate: out.duplicate,
          createdAt: out.createdAt,
        })
      );
    } catch (err) {
      if (err instanceof IdempotencyConflictError) return fail(reply, 409, 'IDEMPOTENCY_CONFLICT');
      throw err;
    }
  });

  /** Read-only status lookup shared by GET and POST: same principal scoping, same 404, same serializer. */
  function sendStatus(reply: FastifyReply, principalId: string, runId: string) {
    const run = coordinator.getStatus(principalId, runId);
    if (!run) return fail(reply, 404, 'NOT_FOUND');
    return reply.code(200).header('cache-control', 'no-store').send(
      RunStatusResponseV1Schema.parse({
        schemaVersion: SCHEMA_VERSION_V1,
        runId: run.runId,
        lifecycleState: run.lifecycleState,
        createdAt: run.createdAt,
        updatedAt: run.updatedAt,
      })
    );
  }

  app.get('/v1/runs/:runId', async (req, reply) => {
    const principal = authenticate(req, reply);
    if (!principal) return reply;
    const { runId } = req.params as { runId: string };
    return sendStatus(reply, principal.principalId, runId);
  });

  // Extension-compatible status: a JSON POST makes Chromium attach the exact extension Origin that the GET
  // form never receives. Authentication and non-disclosure are identical; nothing is written.
  app.post('/v1/runs/:runId/status', async (req, reply) => {
    const principal = authenticate(req, reply);
    if (!principal) return reply;
    const body = RunStatusReadRequestV1Schema.safeParse(req.body);
    if (!body.success) return fail(reply, 400, 'VALIDATION_FAILED');
    const { runId } = req.params as { runId: string };
    return sendStatus(reply, principal.principalId, runId);
  });

  function sendDecision(reply: FastifyReply, out: ReturnType<DurableIntentCoordinator['approveRun']>) {
    switch (out.kind) {
      case 'NOT_FOUND': return fail(reply, 404, 'NOT_FOUND');
      case 'DENIED': return fail(reply, 403, out.code);
      case 'CONFLICT': return fail(reply, 409, 'STATE_CONFLICT');
      case 'OK':
        return reply.code(200).header('cache-control', 'no-store').send(
          RunDecisionResponseV1Schema.parse({
            schemaVersion: SCHEMA_VERSION_V1,
            runId: out.runId,
            lifecycleState: out.lifecycleState,
            updatedAt: out.updatedAt,
            duplicate: out.duplicate,
          })
        );
    }
  }

  app.post('/v1/runs/:runId/approve', async (req, reply) => {
    const principal = authenticate(req, reply);
    if (!principal) return reply;
    const body = ApproveRunRequestV1Schema.safeParse(req.body);
    if (!body.success) return fail(reply, 400, 'VALIDATION_FAILED');
    const { runId } = req.params as { runId: string };
    return sendDecision(
      reply,
      coordinator.approveRun(principal.principalId, runId, body.data.approvalId, body.data.approvalCode)
    );
  });

  app.post('/v1/runs/:runId/cancel', async (req, reply) => {
    const principal = authenticate(req, reply);
    if (!principal) return reply;
    const body = CancelPendingRunRequestV1Schema.safeParse(req.body);
    if (!body.success) return fail(reply, 400, 'VALIDATION_FAILED');
    const { runId } = req.params as { runId: string };
    return sendDecision(reply, coordinator.cancelRun(principal.principalId, runId));
  });
}
