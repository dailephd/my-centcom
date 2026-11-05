import { FastifyInstance, FastifyRequest, FastifyReply } from 'fastify';
import {
  LoopbackHttpRequestV1Schema,
  LoopbackHttpRequestV1,
  LoopbackHttpResponseV1,
  ContractError,
  ContractErrorCode,
  PluginDriver,
} from '@my-centcom/contracts';
import { M03Coordinator } from '../../runs/inMemoryCoordinator.js';
import { authorizeM03Fixture } from '../../projects/fixtureAuthorization.js';

/** Request metadata exposed to tests so real browser request headers can be recorded. */
export interface HttpRequestObservation {
  method: string;
  url: string;
  origin?: string;
  headers: Record<string, string | string[] | undefined>;
}

export interface M03Dependencies {
  driver: PluginDriver;
  authorize: typeof authorizeM03Fixture;
  coordinator: M03Coordinator;
  expectedToken: string;
  observationHook?: (request: LoopbackHttpRequestV1) => void;
  /**
   * Exact browser Origin values allowed to call /v1/dispatch when an Origin header is present.
   * When undefined, only `chrome-extension://` origins are accepted. An Origin header is a
   * browser-enforced hint, NOT authentication: ordinary local clients may omit it.
   */
  allowedOrigins?: string[];
  requestObserver?: (observation: HttpRequestObservation) => void;
}

const UNKNOWN_REQUEST_ID = 'req.m03-unknown';
const MAX_REQUEST_ID_LENGTH = 256;

function mapErrorCodeToHttpStatus(code: ContractErrorCode): number {
  switch (code) {
    case 'UNSUPPORTED_PROTOCOL_VERSION':
    case 'INVALID_PAYLOAD':
      return 400;
    case 'MISSING_OR_INVALID_AUTHORIZATION':
      return 401;
    case 'UNAUTHORIZED_PROJECT_OR_OPERATION':
    case 'CONTENT_BOUNDS_OR_PATH_DENIAL':
      return 403;
    case 'STALE_REQUEST_OR_SELECTION':
    case 'IDEMPOTENCY_CONFLICT':
    case 'DUPLICATE_REQUEST':
    case 'DUPLICATE_OR_CONFLICTING_INVOCATION':
    case 'WORKTREE_BUSY':
      return 409;
    case 'NATIVE_CLI_FAILURE':
      return 502;
    case 'UNKNOWN_PROCESS_OUTCOME':
    case 'OFFLINE_OR_UNAVAILABLE_SERVICE':
      return 503;
    case 'TIMEOUT':
      return 504;
    case 'INTERNAL_ERROR':
    default:
      return 500;
  }
}

function safeRequestId(value: unknown): string {
  return typeof value === 'string' && value.length > 0 && value.length <= MAX_REQUEST_ID_LENGTH
    ? value
    : UNKNOWN_REQUEST_ID;
}

function correlationFromBody(body: unknown): string {
  if (typeof body === 'object' && body !== null && 'requestId' in body) {
    return safeRequestId((body as Record<string, unknown>).requestId);
  }
  return UNKNOWN_REQUEST_ID;
}

/**
 * Sends a LoopbackHttpResponseV1 error envelope containing a valid ContractErrorV1.
 * Top-level errorCode/message/correlationId mirror the nested error for M03 client compatibility.
 */
function sendContractError(reply: FastifyReply, contractError: ContractError) {
  const httpStatus = mapErrorCodeToHttpStatus(contractError.errorCode);
  const errorJson = contractError.toJSON();
  return reply.status(httpStatus).send({
    schemaVersion: 1,
    requestId: safeRequestId(contractError.correlationId),
    statusCode: httpStatus,
    errorCode: contractError.errorCode,
    message: contractError.message,
    correlationId: contractError.correlationId,
    timestamp: contractError.timestamp,
    details: contractError.details,
    error: errorJson,
  });
}

function internalError(correlationId: string): ContractError {
  // Sanitized: never include stack traces, driver exception text, or configuration.
  return new ContractError({
    errorCode: 'INTERNAL_ERROR',
    message: 'Internal server error',
    correlationId,
  });
}

/**
 * Registers M03/M04 Fastify HTTP dispatch routes.
 * Endpoints:
 *   GET /health
 *   POST /v1/dispatch
 */
export function registerDispatchRoutes(
  app: FastifyInstance,
  dependencies: M03Dependencies
): void {
  // Framework-level failures (malformed JSON, unsupported media type, oversize body, ...)
  app.setErrorHandler((error: unknown, req: FastifyRequest, reply: FastifyReply) => {
    const correlationId = correlationFromBody(req.body);
    const statusCode = (error as { statusCode?: unknown }).statusCode;
    if (typeof statusCode === 'number' && statusCode >= 400 && statusCode < 500) {
      return sendContractError(
        reply,
        new ContractError({
          errorCode: 'INVALID_PAYLOAD',
          message: 'Request could not be parsed as a valid JSON request',
          correlationId,
        })
      );
    }
    return sendContractError(reply, internalError(correlationId));
  });

  app.addHook('onRequest', async (req: FastifyRequest) => {
    if (!dependencies.requestObserver) {
      return;
    }
    try {
      dependencies.requestObserver({
        method: req.method,
        url: req.url,
        origin: typeof req.headers.origin === 'string' ? req.headers.origin : undefined,
        headers: { ...req.headers },
      });
    } catch {
      // Observation must never affect request handling.
    }
  });

  const isOriginAllowed = (origin: string): boolean => {
    const allowed = dependencies.allowedOrigins;
    if (allowed) {
      return allowed.includes(origin);
    }
    return origin.startsWith('chrome-extension://');
  };

  // GET /health
  app.get('/health', async (_req: FastifyRequest, reply: FastifyReply) => {
    return reply.status(200).send({
      status: 'ok',
      schemaVersion: 1,
      timestamp: new Date().toISOString(),
    });
  });

  // POST /v1/dispatch
  app.post(
    '/v1/dispatch',
    {
      // Runs before body parsing so an untrusted web origin never reaches validation or the driver.
      onRequest: async (req: FastifyRequest, reply: FastifyReply) => {
        const origin = req.headers.origin;
        if (origin !== undefined && !(typeof origin === 'string' && isOriginAllowed(origin))) {
          return sendContractError(
            reply,
            new ContractError({
              errorCode: 'UNAUTHORIZED_PROJECT_OR_OPERATION',
              message: 'Request origin is not trusted',
              correlationId: UNKNOWN_REQUEST_ID,
              details: { reason: 'UNTRUSTED_ORIGIN' },
            })
          );
        }
        return undefined;
      },
    },
    async (req: FastifyRequest, reply: FastifyReply) => {
      let correlationRequestId = correlationFromBody(req.body);

      try {
        const rawBody = req.body;
        if (!rawBody || typeof rawBody !== 'object' || Array.isArray(rawBody)) {
          throw new ContractError({
            errorCode: 'INVALID_PAYLOAD',
            message: 'Request body must be a valid JSON object',
            correlationId: correlationRequestId,
          });
        }

        const bodyObj = rawBody as Record<string, unknown>;

        if (bodyObj.schemaVersion !== 1) {
          throw new ContractError({
            errorCode: 'UNSUPPORTED_PROTOCOL_VERSION',
            message: 'Unsupported schema version (expected 1)',
            correlationId: correlationRequestId,
          });
        }

        // A missing credential is an authorization failure, not a payload-shape failure.
        if (typeof bodyObj.authToken !== 'string' || bodyObj.authToken.length === 0) {
          throw new ContractError({
            errorCode: 'MISSING_OR_INVALID_AUTHORIZATION',
            message: 'Missing or invalid authorization token',
            correlationId: correlationRequestId,
          });
        }

        // Untrusted body: validate completely before authorization or any driver execution.
        const parseResult = LoopbackHttpRequestV1Schema.safeParse(rawBody);
        if (!parseResult.success) {
          throw new ContractError({
            errorCode: 'INVALID_PAYLOAD',
            message: 'Payload validation failed',
            correlationId: correlationRequestId,
            details: {
              issues: parseResult.error.issues.map((issue) => ({
                path: issue.path.join('.'),
                code: issue.code,
              })),
            },
          });
        }

        const loopbackRequest: LoopbackHttpRequestV1 = parseResult.data;
        correlationRequestId = loopbackRequest.requestId;

        if (loopbackRequest.action === 'DISPATCH_PROMPT') {
          const missing: string[] = [];
          if (!loopbackRequest.pluginId) missing.push('pluginId');
          if (!loopbackRequest.operationId) missing.push('operationId');
          if (!loopbackRequest.idempotencyKey) missing.push('idempotencyKey');
          const prompt = loopbackRequest.payload?.prompt;
          if (typeof prompt !== 'string' || prompt.trim().length === 0) missing.push('payload.prompt');
          if (missing.length > 0) {
            throw new ContractError({
              errorCode: 'INVALID_PAYLOAD',
              message: 'Missing or empty required dispatch fields',
              correlationId: loopbackRequest.requestId,
              projectId: loopbackRequest.projectId,
              details: { missing },
            });
          }
        }

        // Only the fixture authorizer can mint an approved invocation.
        const authorizedInvocation = dependencies.authorize(
          loopbackRequest,
          dependencies.expectedToken
        );

        const dispatchResult = await dependencies.coordinator.dispatch(
          authorizedInvocation,
          loopbackRequest.requestId
        );

        if (dependencies.observationHook) {
          try {
            dependencies.observationHook(loopbackRequest);
          } catch {
            // Observation hook must not fail response
          }
        }

        const response: LoopbackHttpResponseV1 = {
          schemaVersion: 1,
          requestId: loopbackRequest.requestId,
          statusCode: 200,
          data: {
            runId: dispatchResult.runId,
            status: dispatchResult.lifecycleRecord.currentState,
            outputSummary: dispatchResult.result.outputSummary,
            result: dispatchResult.result,
            events: dispatchResult.events,
            lifecycleRecord: dispatchResult.lifecycleRecord,
          },
        };

        return reply.status(200).send(response);
      } catch (err: unknown) {
        const contractError =
          err instanceof ContractError ? err : internalError(correlationRequestId);
        return sendContractError(reply, contractError);
      }
    }
  );
}
