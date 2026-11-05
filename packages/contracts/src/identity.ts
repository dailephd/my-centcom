import { z } from 'zod';

/**
 * Explicit schema version 1 for initial transport and persisted payload contracts.
 */
export const SCHEMA_VERSION_V1 = 1 as const;
export const SchemaVersionV1Schema = z.literal(SCHEMA_VERSION_V1);
export type SchemaVersionV1 = z.infer<typeof SchemaVersionV1Schema>;

/**
 * Distinct identity schemas and branded types.
 * Invariant: Never reuse one identity type to represent another.
 */
export const ProjectIdSchema = z.string().min(1).brand<'ProjectId'>();
export type ProjectId = z.infer<typeof ProjectIdSchema>;

export const PluginIdSchema = z.string().min(1).brand<'PluginId'>();
export type PluginId = z.infer<typeof PluginIdSchema>;

export const OperationIdSchema = z.string().min(1).brand<'OperationId'>();
export type OperationId = z.infer<typeof OperationIdSchema>;

export const AuthorizationGrantIdSchema = z.string().min(1).brand<'AuthorizationGrantId'>();
export type AuthorizationGrantId = z.infer<typeof AuthorizationGrantIdSchema>;

export const BrowserRequestIdSchema = z.string().min(1).brand<'BrowserRequestId'>();
export type BrowserRequestId = z.infer<typeof BrowserRequestIdSchema>;

export const IdempotencyKeySchema = z.string().min(1).brand<'IdempotencyKey'>();
export type IdempotencyKey = z.infer<typeof IdempotencyKeySchema>;

export const RunIdSchema = z.string().min(1).brand<'RunId'>();
export type RunId = z.infer<typeof RunIdSchema>;

export const AgentSessionIdSchema = z.string().min(1).brand<'AgentSessionId'>();
export type AgentSessionId = z.infer<typeof AgentSessionIdSchema>;

export const AgentTurnIdSchema = z.string().min(1).brand<'AgentTurnId'>();
export type AgentTurnId = z.infer<typeof AgentTurnIdSchema>;

export const EventIdSchema = z.string().min(1).brand<'EventId'>();
export type EventId = z.infer<typeof EventIdSchema>;

export const ArtifactIdSchema = z.string().min(1).brand<'ArtifactId'>();
export type ArtifactId = z.infer<typeof ArtifactIdSchema>;

export const ShipmentIdSchema = z.string().min(1).brand<'ShipmentId'>();
export type ShipmentId = z.infer<typeof ShipmentIdSchema>;

export const PromptSnapshotIdSchema = z.string().min(1).brand<'PromptSnapshotId'>();
export type PromptSnapshotId = z.infer<typeof PromptSnapshotIdSchema>;

/**
 * Helper builders with runtime validation.
 */
export const createProjectId = (id: string): ProjectId => ProjectIdSchema.parse(id);
export const createPluginId = (id: string): PluginId => PluginIdSchema.parse(id);
export const createOperationId = (id: string): OperationId => OperationIdSchema.parse(id);
export const createAuthorizationGrantId = (id: string): AuthorizationGrantId => AuthorizationGrantIdSchema.parse(id);
export const createBrowserRequestId = (id: string): BrowserRequestId => BrowserRequestIdSchema.parse(id);
export const createIdempotencyKey = (id: string): IdempotencyKey => IdempotencyKeySchema.parse(id);
export const createRunId = (id: string): RunId => RunIdSchema.parse(id);
export const createAgentSessionId = (id: string): AgentSessionId => AgentSessionIdSchema.parse(id);
export const createAgentTurnId = (id: string): AgentTurnId => AgentTurnIdSchema.parse(id);
export const createEventId = (id: string): EventId => EventIdSchema.parse(id);
export const createArtifactId = (id: string): ArtifactId => ArtifactIdSchema.parse(id);
export const createShipmentId = (id: string): ShipmentId => ShipmentIdSchema.parse(id);
export const createPromptSnapshotId = (id: string): PromptSnapshotId => PromptSnapshotIdSchema.parse(id);
