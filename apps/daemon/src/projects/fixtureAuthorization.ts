import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import {
  LoopbackHttpRequestV1,
  AuthorizedInvocation,
  AuthorizedInvocationSchema,
  ContractError,
  ContractErrorCode,
  BoundedFileRequestV1,
  BoundedFileRequestV1Schema,
  createRunId,
  createAuthorizationGrantId,
} from '@my-centcom/contracts';

export const FIXTURE_PROJECT_ID = 'project.m03-fixture';
export const FIXTURE_PLUGIN_ID = 'plugin.m03-fake';
export const FIXTURE_OPERATION_ID = 'run-sentinel';

/**
 * Registry of invocations minted by authorizeM03Fixture.
 * Invariant: a structurally valid AuthorizedInvocation is NOT proof of authorization;
 * only objects issued by this module are recognized by the coordinator.
 */
const issuedInvocations = new WeakSet<object>();

export function isFixtureIssuedInvocation(value: unknown): boolean {
  return typeof value === 'object' && value !== null && issuedInvocations.has(value);
}

function tokensMatch(provided: string, expected: string): boolean {
  const a = createHash('sha256').update(provided, 'utf8').digest();
  const b = createHash('sha256').update(expected, 'utf8').digest();
  return timingSafeEqual(a, b);
}

/**
 * Fixture authorization check for M03 walking skeleton.
 * Invariant: Authorization is not inferred from structure; it requires explicit fixture matching.
 */
export function authorizeM03Fixture(
  request: LoopbackHttpRequestV1,
  expectedToken: string
): AuthorizedInvocation {
  if (!request.authToken || !expectedToken || !tokensMatch(request.authToken, expectedToken)) {
    throw new ContractError({
      errorCode: 'MISSING_OR_INVALID_AUTHORIZATION',
      message: 'Invalid or missing fixture authorization token',
      correlationId: request.requestId,
      projectId: request.projectId,
    });
  }

  if (request.action !== 'DISPATCH_PROMPT') {
    throw new ContractError({
      errorCode: 'UNAUTHORIZED_PROJECT_OR_OPERATION',
      message: `Unauthorized action for M03 fixture: ${request.action}`,
      correlationId: request.requestId,
      projectId: request.projectId,
    });
  }

  if (request.projectId !== FIXTURE_PROJECT_ID) {
    throw new ContractError({
      errorCode: 'UNAUTHORIZED_PROJECT_OR_OPERATION',
      message: `Unauthorized project ID: ${request.projectId}`,
      correlationId: request.requestId,
      projectId: request.projectId,
    });
  }

  if (request.pluginId !== FIXTURE_PLUGIN_ID) {
    throw new ContractError({
      errorCode: 'UNAUTHORIZED_PROJECT_OR_OPERATION',
      message: `Unauthorized plugin ID: ${request.pluginId}`,
      correlationId: request.requestId,
      projectId: request.projectId,
    });
  }

  if (request.operationId !== FIXTURE_OPERATION_ID) {
    throw new ContractError({
      errorCode: 'UNAUTHORIZED_PROJECT_OR_OPERATION',
      message: `Unauthorized operation ID: ${request.operationId}`,
      correlationId: request.requestId,
      projectId: request.projectId,
    });
  }

  if (!request.idempotencyKey) {
    throw new ContractError({
      errorCode: 'INVALID_PAYLOAD',
      message: 'Missing required idempotencyKey for DISPATCH_PROMPT',
      correlationId: request.requestId,
      projectId: request.projectId,
    });
  }

  const prompt = request.payload.prompt;
  if (typeof prompt !== 'string' || prompt.trim().length === 0) {
    throw new ContractError({
      errorCode: 'INVALID_PAYLOAD',
      message: 'Payload prompt must be a non-empty string',
      correlationId: request.requestId,
      projectId: request.projectId,
    });
  }

  const runId = createRunId(`run.m03-${randomUUID()}`);
  const authorizationGrantId = createAuthorizationGrantId(`grant.m03-${randomUUID()}`);

  const invocation = AuthorizedInvocationSchema.parse({
    schemaVersion: 1,
    runId,
    projectId: request.projectId,
    pluginId: request.pluginId,
    operationId: request.operationId,
    authorizationGrantId,
    idempotencyKey: request.idempotencyKey,
    params: request.payload,
    workingDirectory: process.cwd(),
    securityTier: 'PATH_CHECKS_ONLY',
    timeoutMs: 30000,
    createdAt: new Date().toISOString(),
  });
  Object.freeze(invocation);
  issuedInvocations.add(invocation);
  return invocation;
}

// ---------------------------------------------------------------------------
// Read-only fixture evidence authorization (M04, K03/K05 read-only branch)
// ---------------------------------------------------------------------------

/** Capability name for the read-only fixture branch. Deliberately independent of mutating dispatch. */
export const READ_ONLY_FIXTURE_CAPABILITY = 'READ_ONLY_FIXTURE_EVIDENCE' as const;

/** Only these exact relative paths may ever be requested. Anything else fails closed. */
export const FIXTURE_ALLOWED_EVIDENCE_PATHS: ReadonlySet<string> = new Set(['reports/m04-evidence.txt']);

/** Upper bound for fixture reads, independent of the contract's 10 MiB ceiling. */
export const FIXTURE_MAX_READ_BYTES = 64 * 1024;

const READ_PAYLOAD_KEYS: ReadonlySet<string> = new Set(['relativePath', 'maxBytes', 'maxLines']);

/**
 * In-memory evidence declared by a deterministic test fixture. This is NOT a project context
 * service (C07), artifact service (C08) or durable store (C09). It is supplied through an
 * explicit dependency; production code never imports a fixture path.
 */
export interface FixtureEvidenceFile {
  /** Truthful identity of the in-memory record (not a real filesystem path). */
  canonicalPath: string;
  content: string;
}

export interface FixtureReturnCandidates {
  runId: string;
  conversationId: string;
  /** Every artifact the fixture declares, including ones that are NOT selected. Untrusted until parsed. */
  artifacts: unknown[];
  /** Artifact ids the fixture declares as selected for return. */
  selectedArtifactIds: string[];
}

export interface FixtureEvidenceSource {
  readonly kind: 'FIXTURE_IN_MEMORY';
  /** Must return undefined for any record the fixture does not explicitly declare. */
  readFile(projectId: string, relativePath: string): FixtureEvidenceFile | undefined;
  getReturnCandidates(projectId: string): FixtureReturnCandidates | undefined;
}

export interface ReadOnlyEvidenceGrant {
  readonly capability: typeof READ_ONLY_FIXTURE_CAPABILITY;
  readonly projectId: string;
  readonly fileRequest: BoundedFileRequestV1;
}

const issuedReadOnlyGrants = new WeakSet<object>();

export function isIssuedReadOnlyGrant(value: unknown): boolean {
  return typeof value === 'object' && value !== null && issuedReadOnlyGrants.has(value);
}

export type ReadOnlyAuthorizer = typeof authorizeFixtureReadOnly;

/**
 * Authorizes one read-only GET_CONTEXT request. Order: credential, action, project, absence of any
 * driver-selection fields, strict payload keys, contract bounds, exact path allowlist.
 * Invariant: a successful schema parse is not authorization; only an allowlisted path is.
 */
export function authorizeFixtureReadOnly(
  request: LoopbackHttpRequestV1,
  expectedToken: string
): ReadOnlyEvidenceGrant {
  const fail = (errorCode: ContractErrorCode, message: string, details?: Record<string, unknown>) =>
    new ContractError({
      errorCode,
      message,
      correlationId: request.requestId,
      projectId: request.projectId,
      ...(details ? { details } : {}),
    });

  if (!request.authToken || !expectedToken || !tokensMatch(request.authToken, expectedToken)) {
    throw fail('MISSING_OR_INVALID_AUTHORIZATION', 'Invalid or missing fixture authorization token');
  }
  if (request.action !== 'GET_CONTEXT') {
    throw fail('UNAUTHORIZED_PROJECT_OR_OPERATION', `Not a read-only evidence action: ${request.action}`);
  }
  if (request.projectId !== FIXTURE_PROJECT_ID) {
    throw fail('UNAUTHORIZED_PROJECT_OR_OPERATION', `Unauthorized project ID: ${request.projectId}`);
  }
  if (
    request.pluginId !== undefined ||
    request.operationId !== undefined ||
    request.idempotencyKey !== undefined
  ) {
    throw fail('INVALID_PAYLOAD', 'Read-only evidence requests must not select a plugin, operation or idempotency key');
  }

  const payload = request.payload;
  const unknownKeys = Object.keys(payload).filter((key) => !READ_PAYLOAD_KEYS.has(key));
  if (unknownKeys.length > 0) {
    throw fail('INVALID_PAYLOAD', 'Unexpected read-only payload fields', { unknownKeys });
  }

  // The project identity comes from the authenticated envelope, never from the payload.
  const parsed = BoundedFileRequestV1Schema.safeParse({
    schemaVersion: 1,
    projectId: request.projectId,
    relativePath: payload.relativePath,
    maxBytes: payload.maxBytes,
    ...(payload.maxLines !== undefined ? { maxLines: payload.maxLines } : {}),
  });
  if (!parsed.success || parsed.data.maxBytes > FIXTURE_MAX_READ_BYTES) {
    throw fail('INVALID_PAYLOAD', 'Invalid byte/line bounds or relative path', {
      issues: parsed.success ? [{ path: 'maxBytes', code: 'too_big' }] : parsed.error.issues.map((i) => ({ path: i.path.join('.'), code: i.code })),
    });
  }

  if (!FIXTURE_ALLOWED_EVIDENCE_PATHS.has(parsed.data.relativePath)) {
    throw fail('CONTENT_BOUNDS_OR_PATH_DENIAL', 'Requested path is not an allowlisted fixture record');
  }

  const grant: ReadOnlyEvidenceGrant = Object.freeze({
    capability: READ_ONLY_FIXTURE_CAPABILITY,
    projectId: request.projectId,
    fileRequest: Object.freeze(parsed.data) as BoundedFileRequestV1,
  });
  issuedReadOnlyGrants.add(grant);
  return grant;
}
