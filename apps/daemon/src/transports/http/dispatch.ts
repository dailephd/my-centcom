import { FastifyInstance, FastifyRequest, FastifyReply } from 'fastify';
import {
  LoopbackHttpRequestV1Schema,
  LoopbackHttpRequestV1,
  LoopbackHttpResponseV1,
  ContractError,
  ContractErrorCode,
  createBrowserRequestId,
} from '@my-centcom/contracts';
import { M03Coordinator } from '../../runs/inMemoryCoordinator.js';
import { authorizeM03Fixture } from '../../projects/fixtureAuthorization.js';
import { PluginDriver } from '@my-centcom/contracts';

export interface M03Dependencies {
  driver: PluginDriver;
  authorize: typeof authorizeM03Fixture;
  coordinator: M03Coordinator;
  expectedToken: string;
  observationHook?: (request: LoopbackHttpRequestV1) => void;
}

function mapErrorCodeToHttpStatus(code: ContractErrorCode): number {
  switch (code) {
    case 'UNSUPPORTED_PROTOCOL_VERSION':
    case 'INVALID_PAYLOAD':
      return 400;
    case 'MISSING_OR_INVALID_AUTHORIZATION':
      return 401;
    case 'UNAUTHORIZED_PROJECT_OR_OPERATION':
      return 403;
    case 'IDEMPOTENCY_CONFLICT':
    case 'DUPLICATE_REQUEST':
    case 'DUPLICATE_OR_CONFLICTING_INVOCATION':
      return 409;
    case 'OFFLINE_OR_UNAVAILABLE_SERVICE':
      return 503;
    default:
      return 400;
  }
}

/**
 * Registers M03 Fastify HTTP dispatch routes.
 * Endpoints:
 *   GET /health
 *   POST /v1/dispatch
 */
export function registerDispatchRoutes(
  app: FastifyInstance,
  dependencies: M03Dependencies
): void {
  // GET /health
  app.get('/health', async (_req: FastifyRequest, reply: FastifyReply) => {
    return reply.status(200).send({
      status: 'ok',
      schemaVersion: 1,
      timestamp: new Date().toISOString(),
    });
  });

  // POST /v1/dispatch
  app.post('/v1/dispatch', async (req: FastifyRequest, reply: FastifyReply) => {
    let correlationRequestId = 'req.m03-unknown';
    if (typeof req.body === 'object' && req.body !== null && 'requestId' in req.body) {
      correlationRequestId = String((req.body as Record<string, unknown>).requestId);
    }

    try {
      const rawBody = req.body;
      if (!rawBody || typeof rawBody !== 'object') {
        throw new ContractError({
          errorCode: 'INVALID_PAYLOAD',
          message: 'Request body must be a valid JSON object',
          correlationId: correlationRequestId,
        });
      }

      const bodyObj = rawBody as Record<string, unknown>;

      // Check schema version explicitly
      if (bodyObj.schemaVersion !== 1) {
        throw new ContractError({
          errorCode: 'UNSUPPORTED_PROTOCOL_VERSION',
          message: `Unsupported schema version: ${String(bodyObj.schemaVersion)} (expected 1)`,
          correlationId: correlationRequestId,
        });
      }

      // Parse against LoopbackHttpRequestV1Schema
      const parseResult = LoopbackHttpRequestV1Schema.safeParse(rawBody);
      if (!parseResult.success) {
        throw new ContractError({
          errorCode: 'INVALID_PAYLOAD',
          message: `Payload validation failed: ${parseResult.error.message}`,
          correlationId: correlationRequestId,
          details: { issues: parseResult.error.issues },
        });
      }

      const loopbackRequest: LoopbackHttpRequestV1 = parseResult.data;
      correlationRequestId = loopbackRequest.requestId;

      // For DISPATCH_PROMPT, enforce non-optional fields
      if (loopbackRequest.action === 'DISPATCH_PROMPT') {
        if (!loopbackRequest.pluginId) {
          throw new ContractError({
            errorCode: 'INVALID_PAYLOAD',
            message: 'Missing required pluginId for DISPATCH_PROMPT',
            correlationId: loopbackRequest.requestId,
            projectId: loopbackRequest.projectId,
          });
        }

        if (!loopbackRequest.operationId) {
          throw new ContractError({
            errorCode: 'INVALID_PAYLOAD',
            message: 'Missing required operationId for DISPATCH_PROMPT',
            correlationId: loopbackRequest.requestId,
            projectId: loopbackRequest.projectId,
          });
        }

        if (!loopbackRequest.idempotencyKey) {
          throw new ContractError({
            errorCode: 'INVALID_PAYLOAD',
            message: 'Missing required idempotencyKey for DISPATCH_PROMPT',
            correlationId: loopbackRequest.requestId,
            projectId: loopbackRequest.projectId,
          });
        }

        const prompt = loopbackRequest.payload?.prompt;
        if (typeof prompt !== 'string' || prompt.trim().length === 0) {
          throw new ContractError({
            errorCode: 'INVALID_PAYLOAD',
            message: 'Missing or empty payload.prompt for DISPATCH_PROMPT',
            correlationId: loopbackRequest.requestId,
            projectId: loopbackRequest.projectId,
          });
        }
      }

      // Authorize against fixture policy
      const authorizedInvocation = dependencies.authorize(
        loopbackRequest,
        dependencies.expectedToken
      );

      // Execute through in-memory coordinator
      const dispatchResult = await dependencies.coordinator.dispatch(
        authorizedInvocation,
        loopbackRequest.requestId
      );

      // Call optional observation hook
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
          status: 'COMPLETED',
          outputSummary: dispatchResult.result.outputSummary,
          result: dispatchResult.result,
          events: dispatchResult.events,
          lifecycleRecord: dispatchResult.lifecycleRecord,
        },
      };

      return reply.status(200).send(response);
    } catch (err: unknown) {
      let contractError: ContractError;
      if (err instanceof ContractError) {
        contractError = err;
      } else {
        const message = err instanceof Error ? err.message : String(err);
        contractError = new ContractError({
          errorCode: 'INVALID_PAYLOAD',
          message: `Request failed: ${message}`,
          correlationId: correlationRequestId,
        });
      }

      const httpStatus = mapErrorCodeToHttpStatus(contractError.errorCode);
      const errorJson = contractError.toJSON();

      // Return composite object satisfying both LoopbackHttpResponseV1 and ContractErrorV1
      const errorResponse = {
        schemaVersion: 1,
        requestId: createBrowserRequestId(
          correlationRequestId.startsWith('req.') ? correlationRequestId : `req.${correlationRequestId}`
        ),
        statusCode: httpStatus,
        errorCode: contractError.errorCode,
        message: contractError.message,
        correlationId: contractError.correlationId,
        timestamp: contractError.timestamp,
        details: contractError.details,
        error: errorJson,
      };

      return reply.status(httpStatus).send(errorResponse);
    }
  });
}
