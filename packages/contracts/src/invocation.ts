import { z } from 'zod';
import {
  SchemaVersionV1Schema,
  ProjectIdSchema,
  PluginIdSchema,
  OperationIdSchema,
  AuthorizationGrantIdSchema,
  BrowserRequestIdSchema,
  IdempotencyKeySchema,
  RunIdSchema,
} from './identity.js';
import { SecurityTierSchema, EffectClassSchema } from './effects.js';

/**
 * Unauthorized operation request submitted by user/browser.
 * Invariant: Must not be treated as an authorized invocation without an explicit grant.
 */
export const OperationRequestV1Schema = z.object({
  schemaVersion: SchemaVersionV1Schema,
  requestId: BrowserRequestIdSchema,
  projectId: ProjectIdSchema,
  pluginId: PluginIdSchema,
  operationId: OperationIdSchema,
  idempotencyKey: IdempotencyKeySchema,
  params: z.record(z.string(), z.unknown()),
  requestedAt: z.string().datetime(),
  requiresUserApproval: z.boolean(),
});
export type OperationRequestV1 = z.infer<typeof OperationRequestV1Schema>;

/**
 * Authorized invocation approved by the project authorization authority.
 * Invariant: Contains an authentic AuthorizationGrantId and assigned RunId.
 */
export const AuthorizedInvocationSchema = z.object({
  schemaVersion: SchemaVersionV1Schema,
  runId: RunIdSchema,
  projectId: ProjectIdSchema,
  pluginId: PluginIdSchema,
  operationId: OperationIdSchema,
  authorizationGrantId: AuthorizationGrantIdSchema,
  idempotencyKey: IdempotencyKeySchema,
  params: z.record(z.string(), z.unknown()),
  workingDirectory: z.string().min(1),
  securityTier: SecurityTierSchema,
  timeoutMs: z.number().int().positive(),
  createdAt: z.string().datetime(),
});
export type AuthorizedInvocation = z.infer<typeof AuthorizedInvocationSchema>;

/**
 * Validates whether an untrusted payload satisfies the AuthorizedInvocation contract.
 */
export const isAuthorizedInvocation = (payload: unknown): payload is AuthorizedInvocation => {
  return AuthorizedInvocationSchema.safeParse(payload).success;
};

/**
 * Security Principal Kind.
 * Enforces boundary separation between browser extension, MCP client, and local CLI.
 */
export const SecurityPrincipalKindSchema = z.enum([
  'browser_extension',
  'mcp_client',
  'local_cli',
]);
export type SecurityPrincipalKind = z.infer<typeof SecurityPrincipalKindSchema>;

/**
 * Security Principal Record.
 */
export const SecurityPrincipalV1Schema = z.object({
  id: z.string().min(1),
  kind: SecurityPrincipalKindSchema,
  authenticated: z.boolean(),
  pairingTokenHash: z.string().optional(),
});
export type SecurityPrincipalV1 = z.infer<typeof SecurityPrincipalV1Schema>;

/**
 * Project Grant Contract.
 * Invariant: Operations are authorized only when a specific principal and project grant permits an operation.
 */
export const ProjectGrantV1Schema = z.object({
  schemaVersion: SchemaVersionV1Schema,
  grantId: AuthorizationGrantIdSchema,
  projectId: ProjectIdSchema,
  principalId: z.string().min(1),
  pluginId: PluginIdSchema,
  allowedOperations: z.array(OperationIdSchema),
  maxEffectClass: EffectClassSchema,
  grantedAt: z.string().datetime(),
  expiresAt: z.string().datetime().optional(),
  requiresConfirmation: z.boolean().default(true),
});
export type ProjectGrantV1 = z.infer<typeof ProjectGrantV1Schema>;
