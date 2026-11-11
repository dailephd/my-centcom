import { z } from 'zod';
import { SchemaVersionV1Schema } from './identity.js';
import { RunLifecycleStateSchema } from './lifecycle.js';
import { ExecutionFailureViewSchema } from './executionDiagnostics.js';

/**
 * SW-062 (integrated automation and recovery) contracts. Additive, schema version 1.
 *
 *  K-native  : extension service worker <-> per-user native messaging bootstrap host (C02 platform adapter). Tiny, length-bounded, two message types.
 *  K-boot    : native host -> daemon, POST /v1/bootstrap/session. Requires NO Origin header (a browser page can never present it) and the installation secret.
 *  K-capture : worker -> daemon durable capture store / capture-run / workflow resume / long-poll wait / return receipts and explicit rebind.
 *
 * Nothing here carries an executable, path, argument or environment. A browser click can never choose an effect class or a consent mode.
 */

/** Chrome native messaging host name (lowercase alphanumerics, dots and underscores only). */
export const NATIVE_HOST_NAME = 'com.my_centcom.bridge';
/** Hard ceiling of ONE inbound native message (the extension only ever sends a few dozen bytes). */
export const NATIVE_MAX_INBOUND_BYTES = 4096;
/** Hard ceiling of ONE outbound native message (well under Chrome's 1 MiB limit). */
export const NATIVE_MAX_OUTBOUND_BYTES = 8192;

const ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const IdString = z.string().regex(ID);
const Sha256Hex = z.string().regex(/^[a-f0-9]{64}$/);
const Iso = z.string().datetime();

export const NativeRequestV1Schema = z.discriminatedUnion('type', [
  z.strictObject({ v: z.literal(1), type: z.literal('PING') }),
  z.strictObject({ v: z.literal(1), type: z.literal('CONNECT') }),
]);
export type NativeRequestV1 = z.infer<typeof NativeRequestV1Schema>;

/** Fixed host refusal vocabulary (the host never forwards free text). */
export const NATIVE_HOST_ERROR_CODES = [
  'HOST_MESSAGE_INVALID', 'HOST_MESSAGE_TOO_LARGE', 'HOST_ORIGIN_MISMATCH', 'HOST_NOT_INSTALLED', 'HOST_CONFIG_INVALID', 'HOST_CONFIG_TAMPERED',
  'INSTALL_INTEGRITY_FAILED', 'UPDATE_REQUIRES_RECONSENT', 'INSTALLATION_REVOKED', 'DAEMON_START_FAILED', 'DAEMON_NOT_RESPONDING', 'SESSION_REFUSED', 'HOST_INTERNAL_ERROR',
] as const;
export type NativeHostErrorCode = (typeof NATIVE_HOST_ERROR_CODES)[number];

export const NativeResponseV1Schema = z.union([
  z.strictObject({ v: z.literal(1), ok: z.literal(true), type: z.literal('PONG'), installed: z.boolean(), hostVersion: z.string().max(32) }),
  z.strictObject({
    v: z.literal(1), ok: z.literal(true), type: z.literal('CONNECTED'),
    port: z.number().int().min(1).max(65535), bearerToken: z.string().regex(/^[A-Za-z0-9_-]{16,512}$/), expiresAt: Iso, installationId: IdString, daemonStarted: z.boolean(),
  }),
  z.strictObject({ v: z.literal(1), ok: z.literal(false), code: z.enum(NATIVE_HOST_ERROR_CODES) }),
]);
export type NativeResponseV1 = z.infer<typeof NativeResponseV1Schema>;

/** Coding effects name a stored proposal and its exact reviewed identity; executable and command arguments are never accepted. */
export const CodingReadRequestV1Schema = z.strictObject({ schemaVersion: z.literal(1) });
export const CodingActionRequestV1Schema = z.strictObject({ schemaVersion: z.literal(1), proposalId: z.string().regex(/^prop\.[A-Za-z0-9_-]{16,64}$/), digest: z.string().regex(/^[a-f0-9]{64}$/), action: z.enum(['apply', 'reject', 'test', 'git', 'commit', 'finalize', 'proposal']) });
export type CodingActionRequestV1 = z.infer<typeof CodingActionRequestV1Schema>;
/** Distinct immutable coding deliveries; proposal-only never implies TEST. */
export const CodingResultKindV1Schema = z.enum(['VERIFIED_CODING_RESULT', 'PROPOSAL_ONLY_UNVERIFIED', 'APPLIED_UNTESTED_RESULT', 'COMMITTED_UNTESTED_RESULT']);
export const ReviewedCommitRequestSchema = z.strictObject({schemaVersion:z.literal(1),proposalId:z.string().regex(/^prop\.[A-Za-z0-9_-]{16,64}$/),message:z.string().trim().min(1).max(1000),challenge:Sha256Hex});
export type CodingResultKindV1 = z.infer<typeof CodingResultKindV1Schema>;
/** Separate non-model transaction. Both displayed authorities must be approved. */
export const ReviewedPatchRequestV1Schema = z.strictObject({ schemaVersion: z.literal(1), proposalId: z.string().regex(/^prop\.[A-Za-z0-9_-]{16,64}$/),
  projectId: IdString, digest: Sha256Hex, baseHead: z.string().regex(/^[a-f0-9]{40,64}$/), challenge: Sha256Hex, action: z.enum(['apply', 'cancel']) });
export const ModelExecutionModeSchema = z.enum(['STRICT_ISOLATED', 'TRUSTED_LOCAL_CLI_PROPOSAL_ONLY']);
export type ModelExecutionMode = z.infer<typeof ModelExecutionModeSchema>;
export const TRUSTED_CLI_WARNING = 'Trusted proposal-only CLI: Codex is a trusted local program. It can have your normal OS-level file and network access. The current shared restricted token does not isolate sibling credentials or other agent storage. MCP tool limits are product controls, not OS confidentiality. Only inspection and proposals are authorized; tests, application and commits are not.';
export const TRUSTED_CLI_WARNING_VERSION = 'trusted-cli-proposal-v1';
export const TrustedCliConsentRequestSchema = z.strictObject({ schemaVersion: z.literal(1), projectId: IdString, pluginId: IdString, operationId: IdString,
  action: z.enum(['status', 'accept', 'revoke']), challenge: Sha256Hex.optional(), warningVersion: z.literal(TRUSTED_CLI_WARNING_VERSION).optional() });

// ---- K-boot ------------------------------------------------------------------------------------------------------------------------------

export const BootstrapSessionRequestV1Schema = z.strictObject({
  schemaVersion: SchemaVersionV1Schema,
  installationId: IdString,
  secret: z.string().regex(/^[A-Za-z0-9_-]{32,128}$/),
  extensionOrigin: z.string().regex(/^chrome-extension:\/\/[a-p]{32}$/),
});
export type BootstrapSessionRequestV1 = z.infer<typeof BootstrapSessionRequestV1Schema>;

export const BootstrapSessionResponseV1Schema = z.strictObject({
  schemaVersion: SchemaVersionV1Schema,
  installationId: IdString,
  bearerToken: z.string().min(16).max(512),
  expiresAt: Iso,
});
export type BootstrapSessionResponseV1 = z.infer<typeof BootstrapSessionResponseV1Schema>;

/** Daemon instance identity, published only into the private data root (never over a browser-reachable route). */
export interface DaemonRuntimeRecordV1 { schemaVersion: 1; port: number; pid: number; instanceId: string; startedAt: string }

// ---- K-capture ---------------------------------------------------------------------------------------------------------------------------

export const CAPTURE_MAX_UTF8_BYTES = 32768;
export const CAPTURE_TTL_MS = 30 * 60_000;

/** What the worker learned about the page at the user's gesture. Identity fields are opaque browser values; nothing here is page HTML. */
export const TabBindingV1Schema = z.strictObject({
  tabId: z.number().int().min(0).max(0x7fffffff),
  windowId: z.number().int().min(-1).max(0x7fffffff),
  frameId: z.literal(0),
  documentId: z.string().regex(/^[A-Za-z0-9_-]{1,128}$/),
  nonce: z.string().regex(/^[A-Za-z0-9-]{1,64}$/),
  sourceUrl: z.string().url().max(2048).refine((u) => u.startsWith('https://') || u.startsWith('http://127.0.0.1:'), 'source must be https (or the loopback test origin)'),
});
export type TabBindingV1 = z.infer<typeof TabBindingV1Schema>;

/**
 * What the captured bytes ARE (SW-065). Neither value is verified to be an assistant message; the user's explicit action is the only attestation.
 *  CAPTURED_RENDERED_TEXT  the rendered text of the user's DOM selection on the page (formatting such as code fences may be missing);
 *  PASTED_PLAIN_TEXT       the text/plain flavor of what the USER pasted into the side panel (Ctrl+V), line breaks normalized to LF and nothing else
 *                          changed. Text copied with ChatGPT's own Copy button is normally the message's Markdown source, but that is not verified.
 */
export const CAPTURE_FIDELITIES = ['CAPTURED_RENDERED_TEXT', 'PASTED_PLAIN_TEXT', 'EDITED_TASK_TEXT'] as const;
export const CaptureFidelitySchema = z.enum(CAPTURE_FIDELITIES);
export type CaptureFidelity = z.infer<typeof CaptureFidelitySchema>;

export const CaptureStoreRequestV1Schema = z.strictObject({
  editOf: z.string().regex(/^cap\.[a-f0-9]{32}$/).optional(),
  schemaVersion: SchemaVersionV1Schema,
  text: z.string().min(1),
  sha256: Sha256Hex,
  bytes: z.number().int().min(1).max(CAPTURE_MAX_UTF8_BYTES),
  fidelity: CaptureFidelitySchema,
  /**
   * SW-066: how many CRLF/CR line breaks the producer turned into LF before sending (the one deliberate, disclosed text change on the pasted path; always 0 for a
   * rendered selection). Absent = 0. It is the producer's own count: the daemon cannot recover the original bytes and does not claim to have verified it.
   */
  lineEndingsNormalized: z.number().int().min(0).max(CAPTURE_MAX_UTF8_BYTES).optional(),
  binding: TabBindingV1Schema,
});
export type CaptureStoreRequestV1 = z.infer<typeof CaptureStoreRequestV1Schema>;

export const CaptureStoreResponseV1Schema = z.strictObject({
  schemaVersion: SchemaVersionV1Schema,
  captureId: z.string().regex(/^cap\.[a-f0-9]{32}$/),
  sha256: Sha256Hex,
  bytes: z.number().int(),
  createdAt: Iso,
  expiresAt: Iso,
  duplicate: z.boolean(),
});

export const CaptureRunRequestV1Schema = z.strictObject({
  schemaVersion: SchemaVersionV1Schema,
  projectId: IdString,
  pluginId: IdString,
  operationId: IdString,
});
export type CaptureRunRequestV1 = z.infer<typeof CaptureRunRequestV1Schema>;
export const CodingCaptureRunRequestV1Schema = CaptureRunRequestV1Schema.extend({ executionMode: ModelExecutionModeSchema.optional() });

/** RUN_CLICK: a trusted local grant made the user's own Run click the per-run consent (read-only, verified operations only). */
export const ConsentModeSchema = z.enum(['RUN_CLICK', 'LOCAL_CONFIRM']);
export type ConsentMode = z.infer<typeof ConsentModeSchema>;

export const CaptureRunResponseV1Schema = z.strictObject({
  schemaVersion: SchemaVersionV1Schema,
  runId: z.string().regex(/^run\.[a-f0-9]{32}$/),
  lifecycleState: RunLifecycleStateSchema,
  duplicate: z.boolean(),
  consent: ConsentModeSchema,
  effectClass: z.enum(['read', 'write_project', 'external_network', 'destructive']),
});

export const RunWaitRequestV1Schema = z.strictObject({
  schemaVersion: SchemaVersionV1Schema,
  sinceUpdatedAt: Iso.nullable(),
  timeoutMs: z.number().int().min(0).max(25_000),
});

export const RETURN_STATES = ['RETURN_READY', 'INSERTED_UNSENT', 'RETURN_STALE', 'INSERT_FAILED'] as const;
export const ReturnStateSchema = z.enum(RETURN_STATES);
export type ReturnState = z.infer<typeof ReturnStateSchema>;

export const ReturnReceiptRequestV1Schema = z.strictObject({
  schemaVersion: SchemaVersionV1Schema,
  state: z.enum(['INSERTED_UNSENT', 'RETURN_STALE', 'INSERT_FAILED']),
  code: z.string().regex(/^[A-Z][A-Z0-9_]{1,40}$/).optional(),
  editor: z.enum(['TEXTAREA', 'CONTENTEDITABLE', 'PROSEMIRROR']).optional(),
  sha256: Sha256Hex,
});
export const ReturnRebindRequestV1Schema = z.strictObject({ schemaVersion: SchemaVersionV1Schema, sha256: Sha256Hex, binding: TabBindingV1Schema });

export const WorkflowPreferenceRequestV1Schema = z.strictObject({ schemaVersion: SchemaVersionV1Schema, projectId: IdString, pluginId: IdString, operationId: IdString });
export const WorkflowDismissRequestV1Schema = z.strictObject({ schemaVersion: SchemaVersionV1Schema, captureId: z.string().regex(/^cap\.[a-f0-9]{32}$/) });
export const WorkflowReadRequestV1Schema = z.strictObject({ schemaVersion: SchemaVersionV1Schema,
  watchOnly: z.literal(true).optional(), sinceRevision: Sha256Hex.optional(), timeoutMs: z.number().int().min(0).max(25_000).optional(),
});
/** Conditional notification on the existing authenticated workflow channel; no prompt/result duplication on a quiet connection. */
export const WorkflowWatchResponseSchema = z.strictObject({schemaVersion:z.literal(1), revision:Sha256Hex, changed:z.boolean(), observedAt:Iso, daemonVersion:z.string().max(40)});

const OperationOptionSchema = z.strictObject({
  projectLabel: z.string().max(120).optional(), agentLabel: z.string().max(120).optional(), coding: z.boolean().optional(), strictReady: z.boolean().optional(),
  projectId: IdString, pluginId: IdString, operationId: IdString,
  effectClass: z.enum(['read', 'write_project', 'external_network', 'destructive']),
  consent: ConsentModeSchema,
  expiresAt: Iso,
});
export type OperationOptionV1 = z.infer<typeof OperationOptionSchema>;

export const WorkflowCurrentResponseV1Schema = z.strictObject({
  revision: Sha256Hex.optional(), daemonVersion:z.string().max(40).optional(), observedAt:Iso.optional(),
  schemaVersion: SchemaVersionV1Schema,
  operations: z.array(OperationOptionSchema).max(32),
  preferred: z.strictObject({ projectId: IdString, pluginId: IdString, operationId: IdString }).nullable(),
  capture: z.strictObject({
    captureId: z.string(), text: z.string(), sha256: Sha256Hex, bytes: z.number().int(), createdAt: Iso, expiresAt: Iso,
    state: z.enum(['CAPTURED', 'DISPATCHED', 'EXPIRED']), binding: TabBindingV1Schema, fidelity: CaptureFidelitySchema,
    lineEndingsNormalized: z.number().int().min(0).default(0),
  }).nullable(),
  run: z.strictObject({ runId: z.string(), lifecycleState: RunLifecycleStateSchema, updatedAt: Iso, consent: ConsentModeSchema, failure: ExecutionFailureViewSchema.nullable().optional() }).nullable(),
  ret: z.strictObject({
    returnId: z.string(), sha256: Sha256Hex, bytes: z.number().int(), text: z.string(), state: ReturnStateSchema, code: z.string().nullable(), binding: TabBindingV1Schema, rebinds: z.number().int(),
  }).nullable(),
});
export type WorkflowCurrentResponseV1 = z.infer<typeof WorkflowCurrentResponseV1Schema>;

/** Workflow phases shown by the panel (C11). Derived, never stored. */
export const WORKFLOW_PHASES = [
  'CONNECTING', 'REPAIR', 'NO_CAPTURE', 'CAPTURED', 'AWAITING_RISK_APPROVAL', 'QUEUED', 'RUNNING', 'COMPLETED', 'FAILED', 'UNKNOWN', 'CANCELLED',
  'RETURN_READY', 'INSERTED_UNSENT', 'RETURN_STALE', 'INSERT_FAILED',
] as const;
export type WorkflowPhase = (typeof WORKFLOW_PHASES)[number];

/** SW-097: projections of existing C09 rows, never a second event store. */
export const ActivityRequestSchema = z.strictObject({ schemaVersion: z.literal(1),
  cursor: z.string().max(100).regex(/^\d+:\d+:\d+$/), timeoutMs: z.number().int().min(0).max(8000),
});
export const ActivityEventSchema = z.strictObject({
  id: z.string().regex(/^(?:[LEC]:[1-9][0-9]{0,14}|D:[a-f0-9]{16})$/), ts: Iso, component: z.enum(['C02', 'C05', 'C06', 'C07']),
  severity: z.enum(['INFO', 'WARN', 'ERROR']), status: z.enum(['OBSERVED', 'RECONSTRUCTED', 'STALE', 'UNKNOWN']),
  kind: z.string().max(64), summary: z.string().max(240), runId: IdString,
});
export const ActivityResponseSchema = z.strictObject({ schemaVersion: z.literal(1), runId: IdString,
  cursor: z.string().max(100), collectedAt: Iso, daemonVersion: z.string().max(40),
  phase: z.string().max(64), startedAt: Iso, truncated: z.boolean(),
  events: z.array(ActivityEventSchema).max(80),
});
export type ActivityResponse = z.infer<typeof ActivityResponseSchema>;
