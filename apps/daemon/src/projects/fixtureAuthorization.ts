import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import {
  LoopbackHttpRequestV1,
  AuthorizedInvocation,
  AuthorizedInvocationSchema,
  ContractError,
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
