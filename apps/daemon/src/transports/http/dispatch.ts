import { createHash } from 'node:crypto';
import { FastifyInstance, FastifyRequest, FastifyReply } from 'fastify';
import {
  LoopbackHttpRequestV1Schema,
  LoopbackHttpRequestV1,
  LoopbackHttpResponseV1,
  ContractError,
  ContractErrorCode,
  PluginDriver,
  BoundedFileResponseV1Schema,
  ArtifactRecordV1Schema,
  ArtifactRecordV1,
  ShipmentSelectionV1Schema,
  verifyShipmentProvenance,
  createShipmentId,
} from '@my-centcom/contracts';
import { M03Coordinator } from '../../runs/inMemoryCoordinator.js';
import {
  authorizeM03Fixture,
  authorizeFixtureReadOnly,
  isIssuedReadOnlyGrant,
  FixtureEvidenceSource,
  ReadOnlyAuthorizer,
  ReadOnlyEvidenceGrant,
} from '../../projects/fixtureAuthorization.js';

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
   * When undefined or empty, any request that carries an Origin header is rejected (fail closed).
   * An Origin header is a browser-enforced hint, NOT authentication: ordinary local clients may
   * omit it, and the fixture token plus operation policy remain mandatory either way.
   */
  allowedOrigins?: string[];
  requestObserver?: (observation: HttpRequestObservation) => void;
  /**
   * Explicit test dependency: a deterministic in-memory evidence source for the read-only GET_CONTEXT
   * branch. When absent, read-only requests fail closed. Not a project context or artifact service.
   */
  evidenceSource?: FixtureEvidenceSource;
  /** Read-only capability check; defaults to the fixture authorizer. Independent of `authorize`. */
  authorizeReadOnly?: ReadOnlyAuthorizer;
}

const UNKNOWN_REQUEST_ID = 'req.m03-unknown';
/** Independent inbound byte ceiling, enforced by Fastify before any JSON parsing, Zod validation or authorization. */
export const M03_HTTP_BODY_LIMIT_BYTES = 65536;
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
    case 'CANCELLED':
      // Client-visible representation of an already-canceled operation; the lifecycle
      // record and cancellation receipt stay authoritative. Not a network or native CLI failure.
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

const sha256Hex = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex');

/** Cuts text to at most maxBytes of UTF-8 without splitting a code point, then to maxLines. */
function boundText(text: string, maxBytes: number, maxLines: number | undefined) {
  let bytes = Buffer.from(text, 'utf8');
  let truncated = false;
  if (bytes.length > maxBytes) {
    let end = maxBytes;
    while (end > 0 && (bytes[end] & 0xc0) === 0x80) end--;
    bytes = bytes.subarray(0, end);
    truncated = true;
  }
  let out = bytes.toString('utf8');
  if (maxLines !== undefined) {
    const lines = out.split(/(?<=\n)/);
    if (lines.length > maxLines) {
      out = lines.slice(0, maxLines).join('');
      truncated = true;
    }
  }
  const sizeBytes = Buffer.byteLength(out, 'utf8');
  const lineCount = out.length === 0 ? 0 : out.split('\n').length - (out.endsWith('\n') ? 1 : 0);
  return { content: out, truncated, sizeBytes, lineCount };
}

function integrityFailure(requestId: string, projectId: string, reason: string): ContractError {
  return new ContractError({
    errorCode: 'INTERNAL_ERROR',
    message: 'Evidence integrity check failed',
    correlationId: requestId,
    projectId,
    details: { reason },
  });
}

/**
 * Read-only evidence branch. Never touches the plugin driver or the run coordinator, and never
 * reads the real filesystem: data comes only from the explicitly injected fixture source, and every
 * record is re-validated and digest-checked before it is returned.
 */
function buildEvidenceData(
  grant: ReadOnlyEvidenceGrant,
  source: FixtureEvidenceSource,
  requestId: string
): Record<string, unknown> {
  if (!isIssuedReadOnlyGrant(grant)) {
    throw new ContractError({
      errorCode: 'UNAUTHORIZED_PROJECT_OR_OPERATION',
      message: 'Read-only grant was not issued by the project authorization authority',
      correlationId: requestId,
    });
  }
  const { fileRequest, projectId } = grant;
  const record = source.readFile(projectId, fileRequest.relativePath);
  if (!record) {
    throw new ContractError({
      errorCode: 'CONTENT_BOUNDS_OR_PATH_DENIAL',
      message: 'Requested record is not available',
      correlationId: requestId,
      projectId,
    });
  }

  const bounded = boundText(record.content, fileRequest.maxBytes, fileRequest.maxLines);
  const file = BoundedFileResponseV1Schema.parse({
    schemaVersion: 1,
    projectId,
    relativePath: fileRequest.relativePath,
    canonicalPath: record.canonicalPath,
    sizeBytes: bounded.sizeBytes,
    lineCount: bounded.lineCount,
    truncated: bounded.truncated,
    content: bounded.content,
    sha256: sha256Hex(bounded.content),
    retrievedAt: new Date().toISOString(),
  });

  const data: Record<string, unknown> = {
    kind: 'READ_ONLY_FIXTURE_EVIDENCE',
    readOnly: true,
    file,
    provenance: {
      sourceKind: source.kind,
      realProjectFile: false,
      durableArtifactService: false,
      composerCapability: false,
      pluginDriverInvoked: false,
      userSelection: 'FIXTURE_DECLARED',
    },
  };

  // A selection needs complete content; a truncated read never carries artifact snapshots.
  if (bounded.truncated) {
    data.returnShapeOmitted = 'CONTENT_TRUNCATED';
    return data;
  }
  const candidates = source.getReturnCandidates(projectId);
  if (!candidates) {
    return data;
  }

  const declared = new Map<string, ArtifactRecordV1>();
  for (const raw of candidates.artifacts) {
    const artifact = ArtifactRecordV1Schema.parse(raw);
    if (artifact.projectId !== projectId) throw integrityFailure(requestId, projectId, 'ARTIFACT_PROJECT_MISMATCH');
    declared.set(artifact.artifactId, artifact);
  }
  // Only explicitly selected artifacts are ever copied into the response.
  const selected: ArtifactRecordV1[] = [];
  for (const id of candidates.selectedArtifactIds) {
    const artifact = declared.get(id);
    if (!artifact) throw integrityFailure(requestId, projectId, 'SELECTED_ARTIFACT_UNDECLARED');
    if (
      sha256Hex(artifact.contentSnapshot) !== artifact.immutableSnapshotSha256.toLowerCase() ||
      Buffer.byteLength(artifact.contentSnapshot, 'utf8') !== artifact.sizeBytes
    ) {
      throw integrityFailure(requestId, projectId, 'ARTIFACT_DIGEST_MISMATCH');
    }
    selected.push(artifact);
  }
  if (selected.length === 0) {
    return data;
  }
  const selection = ShipmentSelectionV1Schema.parse({
    schemaVersion: 1,
    shipmentId: createShipmentId('shipment.m04-fixture'),
    runId: candidates.runId,
    selectedItems: selected.map((a) => ({
      artifactId: a.artifactId,
      sha256: a.immutableSnapshotSha256,
      sourcePathAtSnapshot: a.mutableSourcePath,
    })),
    markdownPresentation: selected
      .map((a) => `### ${a.artifactId}\n\`\`\`text\n${a.contentSnapshot}\`\`\``)
      .join('\n\n'),
    selectedAt: new Date().toISOString(),
    // No user has acted yet; approval is recorded only by an explicit browser-side action.
    selectionApprovedByUser: false,
  });
  verifyShipmentProvenance(selection, new Map(selected.map((a) => [a.artifactId as string, a])));
  data.artifacts = selected;
  data.selection = selection;
  data.conversationId = candidates.conversationId;
  return data;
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
function sendContractError(reply: FastifyReply, contractError: ContractError, statusOverride?: number) {
  const httpStatus = statusOverride ?? mapErrorCodeToHttpStatus(contractError.errorCode);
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
    if (statusCode === 413) {
      // Oversized body: rejected by the framework before parsing, authorization or the driver.
      return sendContractError(
        reply,
        new ContractError({
          errorCode: 'INVALID_PAYLOAD',
          message: 'Request body exceeds the permitted size',
          correlationId: UNKNOWN_REQUEST_ID,
          details: { reason: 'BODY_TOO_LARGE', limitBytes: M03_HTTP_BODY_LIMIT_BYTES },
        }),
        413
      );
    }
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
    // Fail closed: with no configured exact origins, every present Origin is rejected.
    // No prefix/wildcard matching: only exact configured values authorize a browser origin.
    const allowed = dependencies.allowedOrigins;
    if (!allowed || allowed.length === 0) {
      return false;
    }
    return allowed.includes(origin);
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

        if (loopbackRequest.action === 'GET_CONTEXT') {
          // Read-only branch: no coordinator, no driver, no run state.
          const grant = (dependencies.authorizeReadOnly ?? authorizeFixtureReadOnly)(
            loopbackRequest,
            dependencies.expectedToken
          );
          if (!dependencies.evidenceSource) {
            throw new ContractError({
              errorCode: 'UNAUTHORIZED_PROJECT_OR_OPERATION',
              message: 'No evidence source is configured',
              correlationId: loopbackRequest.requestId,
              projectId: loopbackRequest.projectId,
            });
          }
          const evidenceResponse: LoopbackHttpResponseV1 = {
            schemaVersion: 1,
            requestId: loopbackRequest.requestId,
            statusCode: 200,
            data: buildEvidenceData(grant, dependencies.evidenceSource, loopbackRequest.requestId),
          };
          return reply.status(200).send(evidenceResponse);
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
