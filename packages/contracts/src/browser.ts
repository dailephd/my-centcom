import { z } from 'zod';
import {
  SchemaVersionV1Schema,
  BrowserRequestIdSchema,
  ProjectIdSchema,
  PluginIdSchema,
  OperationIdSchema,
  IdempotencyKeySchema,
  RunIdSchema,
  ShipmentIdSchema,
  ArtifactIdSchema,
} from './identity.js';
import { ContractErrorV1Schema } from './errors.js';

export const BrowserActionTypeSchema = z.enum([
  'DISPATCH_PROMPT',
  'QUERY_STATUS',
  'GET_CONTEXT',
  'CANCEL_RUN',
  'INJECT_RETURN_CARGO',
]);
export type BrowserActionType = z.infer<typeof BrowserActionTypeSchema>;

/**
 * Transport contract: Page -> Content Script -> Service Worker.
 */
export const BrowserRequestV1Schema = z.object({
  schemaVersion: SchemaVersionV1Schema,
  requestId: BrowserRequestIdSchema,
  action: BrowserActionTypeSchema,
  projectId: ProjectIdSchema,
  pluginId: PluginIdSchema.optional(),
  operationId: OperationIdSchema.optional(),
  payload: z.record(z.string(), z.unknown()),
  conversationId: z.string().min(1),
  timestamp: z.string().datetime(),
});
export type BrowserRequestV1 = z.infer<typeof BrowserRequestV1Schema>;

/**
 * Transport contract: Response back to extension content script and page.
 */
export const BrowserResponseV1Schema = z.object({
  schemaVersion: SchemaVersionV1Schema,
  requestId: BrowserRequestIdSchema,
  status: z.enum(['OK', 'ERROR']),
  data: z.record(z.string(), z.unknown()).optional(),
  error: ContractErrorV1Schema.optional(),
  timestamp: z.string().datetime(),
});
export type BrowserResponseV1 = z.infer<typeof BrowserResponseV1Schema>;

/**
 * Transport contract: Service Worker -> Authenticated Loopback HTTP.
 */
export const LoopbackHttpRequestV1Schema = z.object({
  schemaVersion: SchemaVersionV1Schema,
  requestId: BrowserRequestIdSchema,
  authToken: z.string().min(1),
  action: BrowserActionTypeSchema,
  projectId: ProjectIdSchema,
  pluginId: PluginIdSchema.optional(),
  operationId: OperationIdSchema.optional(),
  payload: z.record(z.string(), z.unknown()),
  idempotencyKey: IdempotencyKeySchema.optional(),
});
export type LoopbackHttpRequestV1 = z.infer<typeof LoopbackHttpRequestV1Schema>;

/**
 * Transport contract: Loopback HTTP Response from Daemon.
 */
export const LoopbackHttpResponseV1Schema = z.object({
  schemaVersion: SchemaVersionV1Schema,
  requestId: BrowserRequestIdSchema,
  statusCode: z.number().int().min(200).max(599),
  data: z.record(z.string(), z.unknown()).optional(),
  error: ContractErrorV1Schema.optional(),
});
export type LoopbackHttpResponseV1 = z.infer<typeof LoopbackHttpResponseV1Schema>;

/**
 * User-approved return cargo targeted for ChatGPT Web composer insertion.
 * Invariant: Browser sandbox security blocks programmatic file attachments;
 * return cargo must be formatted as non-submitting markdown text snippets.
 */
export const ReturnCargoV1Schema = z.object({
  schemaVersion: SchemaVersionV1Schema,
  shipmentId: ShipmentIdSchema,
  runId: RunIdSchema,
  conversationId: z.string().min(1),
  userApproved: z.boolean(),
  markdownSnippet: z.string().min(1),
  selectedArtifactIds: z.array(ArtifactIdSchema),
  generatedAt: z.string().datetime(),
});
export type ReturnCargoV1 = z.infer<typeof ReturnCargoV1Schema>;

/**
 * Transport contract: Optional ChatGPT MCP Tool Invocation (K04).
 * Governs conditional remote MCP transport to daemon gateway (C10).
 * Invariant: Model-initiated execution remains unverified on local workstation (M12).
 */
export const McpToolInvocationRequestV1Schema = z.object({
  schemaVersion: SchemaVersionV1Schema,
  requestId: z.string().min(1),
  mcpPrincipalId: z.string().min(1),
  toolName: z.string().min(1),
  arguments: z.record(z.string(), z.unknown()),
  requestedAt: z.string().datetime(),
});
export type McpToolInvocationRequestV1 = z.infer<typeof McpToolInvocationRequestV1Schema>;

export const McpToolInvocationResponseV1Schema = z.object({
  schemaVersion: SchemaVersionV1Schema,
  requestId: z.string().min(1),
  status: z.enum(['SUCCESS', 'ERROR', 'UNSUPPORTED']),
  result: z.record(z.string(), z.unknown()).optional(),
  error: ContractErrorV1Schema.optional(),
  timestamp: z.string().datetime(),
});
export type McpToolInvocationResponseV1 = z.infer<typeof McpToolInvocationResponseV1Schema>;

/**
 * Transport contract: ChatGPT Composer Insertion Boundary (K12).
 * Governs presentation of approved cargo into the ChatGPT Web composer DOM or clipboard.
 * Invariant: Web sandbox prevents synthetic file drops; actual DOM auto-fill remains unverified (M10).
 */
export const ComposerInsertionV1Schema = z.object({
  schemaVersion: SchemaVersionV1Schema,
  cargo: ReturnCargoV1Schema,
  insertionMode: z.enum(['DOM_TEXTAREA', 'CLIPBOARD_FALLBACK']),
  status: z.enum(['PENDING_USER_APPROVAL', 'INSERTED', 'COPIED_TO_CLIPBOARD', 'FAILED']),
  timestamp: z.string().datetime(),
});
export type ComposerInsertionV1 = z.infer<typeof ComposerInsertionV1Schema>;
