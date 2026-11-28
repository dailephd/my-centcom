import { z } from 'zod';
import { ProjectIdSchema, PluginIdSchema, OperationIdSchema, RunIdSchema, ArtifactIdSchema, BrowserRequestIdSchema, SchemaVersionV1Schema } from './identity.js';
import { ContractErrorCodeSchema } from './errors.js';
import { RunLifecycleStateSchema } from './lifecycle.js';

/** C10 public V1 contract. Registration is data, never permission to execute. */
export const GATEWAY_LIMITS = Object.freeze({ requestBytes: 65536, responseBytes: 65536, documentationBytes: 16384, catalogEntries: 50, cursorCharacters: 1024 });
const id = z.string().min(1).max(128).regex(/^[A-Za-z0-9][A-Za-z0-9._:-]*$/);
const project = id.pipe(ProjectIdSchema), tool = id.pipe(PluginIdSchema), operation = id.pipe(OperationIdSchema);
const run = id.pipe(RunIdSchema), artifact = id.pipe(ArtifactIdSchema), request = id.pipe(BrowserRequestIdSchema);
const cursor = z.string().min(1).max(GATEWAY_LIMITS.cursorCharacters);
const digest = z.string().regex(/^[a-f0-9]{64}$/);
const label = z.string().min(1).max(128).regex(/^[A-Za-z0-9][A-Za-z0-9 ._()+:-]*$/);
const version = z.string().min(1).max(64).regex(/^[A-Za-z0-9][A-Za-z0-9._+-]*$/);
const schemaVersion = SchemaVersionV1Schema;
// Execution adapters additionally validate the reviewed finite argument schema before reservation.
const args = z.record(id, z.union([z.string().max(4096), z.number().finite(), z.boolean(), z.null()])).refine(v => Object.keys(v).length <= 32);
const invocation = { schemaVersion, tool_id: tool, project_id: project, operation_id: operation, arguments: args, request_id: request };
export const GatewayInputs = {
  catalog: z.strictObject({ schemaVersion, project_id: project.optional(), cursor: cursor.optional(), limit: z.number().int().min(1).max(50).optional() }),
  read_documentation: z.strictObject({ schemaVersion, tool_id: tool, section: id.optional(), cursor: cursor.optional() }),
  check_read_access: z.strictObject({ schemaVersion, project_id: project, tool_id: tool, operation_id: operation }),
  run_read: z.strictObject(invocation),
  run_action: z.strictObject(invocation),
  get_run: z.strictObject({ schemaVersion, run_id: run, cursor: cursor.optional() }),
  read_result: z.strictObject({ schemaVersion, run_id: run, artifact_id: artifact.optional(), cursor: cursor.optional() }),
  cancel_run: z.strictObject({ schemaVersion, run_id: run }),
} as const;
export type GatewayOperation = keyof typeof GatewayInputs;

/** Trusted installation contract; never accepted from an MCP or Chrome request. */
const httpsIdentifier = z.string().min(8).max(2048).refine(value => {
  try { const u = new URL(value); return u.protocol === 'https:' && !u.username && !u.password && !u.hash && !u.search && !/[\s"\\]/.test(value); } catch { return false; }
});
export const GATEWAY_READ_SCOPES = ['centcom:catalog', 'centcom:read_documentation'] as const;
export const GATEWAY_EXECUTION_SCOPES = ['centcom:run_read','centcom:run_action'] as const;
export const GatewayResourceMetadataSchema = z.strictObject({
  resource: httpsIdentifier, authorization_servers: z.array(httpsIdentifier).length(1),
  scopes_supported: z.array(z.enum([...GATEWAY_READ_SCOPES,...GATEWAY_EXECUTION_SCOPES])).min(2).max(4).refine(s=>s[0]===GATEWAY_READ_SCOPES[0]&&s[1]===GATEWAY_READ_SCOPES[1]&&new Set(s).size===s.length),
  bearer_methods_supported: z.tuple([z.literal('header')]),
});
export type GatewayResourceMetadata = z.infer<typeof GatewayResourceMetadataSchema>;
export const GatewayOAuthConfigurationSchema = z.strictObject({
  issuer: httpsIdentifier, resource: httpsIdentifier, discoveryUrl: httpsIdentifier,
  introspectionClientId: z.string().min(1).max(256).regex(/^[A-Za-z0-9._:-]+$/),
  introspectionSecretFile: z.string().regex(/^keys\/[A-Za-z0-9_-]+\.dpapi$/).refine(value=>value!=='keys/tunnel-runtime.dpapi'),
  executionScopes:z.array(z.enum(GATEWAY_EXECUTION_SCOPES)).max(2).refine(v=>new Set(v).size===v.length).optional(),
});
export type GatewayOAuthConfiguration = z.infer<typeof GatewayOAuthConfigurationSchema>;
/** Explicit trusted-local disclosure approval; never supplied by model arguments. */
export const GatewayDisclosureReviewSchema = z.strictObject({
  schemaVersion, registrations: z.array(z.strictObject({
    executableFile: z.string().regex(/^(?:gateway-[A-Za-z0-9_-]+|fixture)\.exe$/),
    manifestJson: z.string().min(1).max(16384),
    review: z.strictObject({ toolId: tool, manifestFingerprint: digest, installedVersion: version, displayName: label,
      documentation: z.array(z.strictObject({section:id,text:z.string().min(1).max(16384),sha256:digest,sourceVersion:version})).min(1).max(8),
    }),
  })).length(1),
});
export const InstalledGatewayConfigurationSchema = z.discriminatedUnion('enabled', [
  z.strictObject({ schemaVersion: z.literal(1), enabled: z.literal(false) }),
  z.strictObject({ schemaVersion: z.literal(1), enabled: z.literal(true), oauth: GatewayOAuthConfigurationSchema,
    reviewedDisclosureFile: z.literal('gateway-disclosure.json').optional(),
    tunnel: z.discriminatedUnion('enabled', [
      z.strictObject({ enabled: z.literal(false) }),
      z.strictObject({ enabled: z.literal(true), tunnelId: z.string().regex(/^tunnel_(?:[a-z0-9]{4}_)?[a-z0-9]{32}$/) }),
    ]),
  }),
]);
export type InstalledGatewayConfiguration = z.infer<typeof InstalledGatewayConfigurationSchema>;
export const GatewayCatalogEntrySchema = z.strictObject({
  toolId: tool, displayName: label, installedVersion: version, docsRevision: digest,
  registrationState: z.literal('REVIEWED'), identityPinned: z.literal(true),
  qualification: z.enum(['NOT_VERIFIED','QUALIFIED']), enabled: z.boolean(),
  operations: z.array(z.strictObject({ operationId: operation, inputSchemaDigest: digest,
    effects: z.array(z.enum(['read', 'write_project', 'external_network', 'destructive'])).min(1).max(4),
    availability: z.enum(['CAPABILITY_UNAVAILABLE','AVAILABLE']), permissionRequired: z.literal(true),
    limits: z.strictObject({ timeoutMs: z.number().int().positive().max(3600000), maxOutputBytes: z.number().int().positive().max(65536) }),
  })).max(32),
}).refine(v=>(!v.enabled||v.qualification==='QUALIFIED')&&v.operations.every(o=>o.availability!=='AVAILABLE'||v.enabled&&v.qualification==='QUALIFIED'));
export type GatewayCatalogEntry = z.infer<typeof GatewayCatalogEntrySchema>;
export const GatewayDocumentationSchema = z.strictObject({ toolId: tool, installedVersion: version, docsRevision: digest,
  section: id, text: z.string().refine(s => new TextEncoder().encode(s).length <= GATEWAY_LIMITS.documentationBytes), digest, sourceVersion: version });
const state = RunLifecycleStateSchema;
const evidence = z.strictObject({ projectId: project, relativePath: z.string().min(1).max(256).optional(), startLine: z.number().int().positive().optional(), endLine: z.number().int().positive().optional(), contentSha256: digest, rangeSha256: digest.optional(), cliVersion: version.optional(), docsDigest: digest.optional(), indexSnapshotId: id.optional(), freshness: z.enum(['CURRENT','STALE','NOT_VERIFIED']) });
export const ReadAccessDataSchema = z.strictObject({ ready: z.boolean(), category: z.enum(['READY','OAUTH_REQUIRED','PRINCIPAL','DISCLOSURE','REGISTRATION','CONSENT','CAPABILITY','AUDIT_UNAVAILABLE','NOT_READY_EXPIRING']), refusal: label.optional(), principalBinding: digest, projectId: project, toolId: tool, operationId: operation, effectClass: z.literal('read'), executionIdentity: z.literal('CALLER_TOKEN'), securityTier: z.literal('NOT_ISOLATED'), checkedAt: z.iso.datetime(), expiresAt: z.iso.datetime() });
const data = {
  check_read_access: ReadAccessDataSchema,
  catalog: z.strictObject({ catalogRevision: digest, tools: z.array(GatewayCatalogEntrySchema).max(50) }),
  read_documentation: GatewayDocumentationSchema,
  run_read: z.strictObject({ runId: run, state, acceptedAt: z.iso.datetime(), replayed: z.boolean() }),
  run_action: z.strictObject({ runId: run, state, acceptedAt: z.iso.datetime(), replayed: z.boolean() }),
  get_run: z.strictObject({ runId: run, projectId: project, toolId: tool, operationId: operation, state, lastConfirmedStage: id, events: z.array(z.strictObject({ sequence: z.number().int().positive(), state, occurredAt: z.iso.datetime() })).max(100), nextCursor: cursor.optional() }),
  read_result: z.strictObject({ resultId: id, artifactId: artifact.optional(), text: z.string().max(16384), sha256: digest, provenance: z.array(evidence).max(50), omissions: z.array(label).max(50), freshness: z.enum(['CURRENT','STALE','NOT_VERIFIED']), nextCursor: cursor.optional() }),
  cancel_run: z.strictObject({ runId: run, state, cancelDisposition: z.enum(['REQUESTED','ALREADY_TERMINAL','NOT_EXECUTING']) }),
};
const failure = z.strictObject({ schemaVersion, errorCode: ContractErrorCodeSchema, message: z.literal('Gateway request refused'), correlationId: id, timestamp: z.iso.datetime(), details: z.strictObject({ reason: z.enum(['INVALID_PAYLOAD','NOT_IMPLEMENTED','CAPABILITY_UNAVAILABLE','DENIED','STALE','BOUNDS','AUDIT_UNAVAILABLE','INTERNAL']) }) });
const reply = <T extends z.ZodType>(value: T) => z.strictObject({ schemaVersion, correlationId: id, observedAt: z.iso.datetime(), projectId: project.optional(), toolId: tool.optional(), runId: run.optional(), data: value, warnings: z.array(z.enum(['NOT_ISOLATED','TRUNCATED','UNTRUSTED_DOCUMENTATION'])).max(3), truncated: z.boolean(), nextCursor: cursor.optional(), provenance: z.array(evidence).max(50).optional() });
export const GatewayOutputs = {
  check_read_access: z.union([reply(data.check_read_access), failure]),
  catalog: z.union([reply(data.catalog), failure]), read_documentation: z.union([reply(data.read_documentation), failure]),
  run_read: z.union([reply(data.run_read), failure]), run_action: z.union([reply(data.run_action), failure]),
  get_run: z.union([reply(data.get_run), failure]), read_result: z.union([reply(data.read_result), failure]), cancel_run: z.union([reply(data.cancel_run), failure]),
} as const;
export type GatewayInput<K extends GatewayOperation> = z.infer<(typeof GatewayInputs)[K]>;
export type GatewayOutput<K extends GatewayOperation> = z.infer<(typeof GatewayOutputs)[K]>;
export const GatewayFailureSchema = failure;
