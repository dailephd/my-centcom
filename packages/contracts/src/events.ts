import { z } from 'zod';
import {
  SchemaVersionV1Schema,
  EventIdSchema,
  RunIdSchema,
  ProjectIdSchema,
  PluginIdSchema,
  AgentSessionIdSchema,
  AgentTurnIdSchema,
} from './identity.js';

export const EventKindSchema = z.enum([
  'run_started',
  'stdout_chunk',
  'stderr_chunk',
  'agent_turn_started',
  'agent_turn_completed',
  'agent_message',
  'tool_call',
  'approval_requested',
  'approval_granted',
  'approval_denied',
  'run_completed',
  'run_failed',
  'run_cancelled',
]);
export type EventKind = z.infer<typeof EventKindSchema>;

/**
 * Normalized driver event record.
 * Invariant: Every event carries provenance identities, schema version, timestamp, and typed payload.
 */
export const NormalizedEventV1Schema = z.object({
  schemaVersion: SchemaVersionV1Schema,
  eventId: EventIdSchema,
  runId: RunIdSchema,
  projectId: ProjectIdSchema,
  pluginId: PluginIdSchema,
  timestamp: z.string().datetime(),
  eventKind: EventKindSchema,
  payload: z.record(z.string(), z.unknown()),
  nativeSessionId: AgentSessionIdSchema.optional(),
  nativeTurnId: AgentTurnIdSchema.optional(),
});
export type NormalizedEventV1 = z.infer<typeof NormalizedEventV1Schema>;
export type NormalizedEvent = NormalizedEventV1;
