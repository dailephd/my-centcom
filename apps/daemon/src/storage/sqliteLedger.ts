import { DatabaseSync } from 'node:sqlite';
import { createHash, timingSafeEqual } from 'node:crypto';
import type { CodingResultKindV1 } from '@my-centcom/contracts';
import { InstalledCliRegistrationSchema, type InstalledCliRegistration } from '@my-centcom/contracts';

/**
 * C09 durable ledger (B02-A). Sole owner of SQL and transactions.
 * Secrets are never stored: only SHA-256 digests of random high-entropy values.
 * Database file permissions are NOT restricted by this module (no ACL enforcement is claimed).
 */

export const LEDGER_SCHEMA_VERSION = 19;
/** Expand only the immutable audit operation domain; preserve every historical receipt. */
export const MIGRATION_V19_SQL = `
CREATE TABLE gateway_audit_v19 (
 sequence INTEGER PRIMARY KEY, principal_id TEXT NOT NULL REFERENCES principals(principal_id),
 operation TEXT NOT NULL CHECK(operation IN ('catalog','read_documentation','run_read','run_action','get_run','read_result','cancel_run','check_read_access')),
 decision TEXT NOT NULL CHECK(decision IN ('ALLOW','DENY')), content_sha256 TEXT NOT NULL CHECK(length(content_sha256)=64), occurred_at TEXT NOT NULL
);
INSERT INTO gateway_audit_v19 SELECT sequence,principal_id,operation,decision,content_sha256,occurred_at FROM gateway_audit;
DROP TABLE gateway_audit;
ALTER TABLE gateway_audit_v19 RENAME TO gateway_audit;
CREATE TRIGGER gateway_audit_immutable BEFORE UPDATE ON gateway_audit BEGIN SELECT RAISE(ABORT,'AUDIT_IMMUTABLE'); END;
CREATE TRIGGER gateway_audit_no_delete BEFORE DELETE ON gateway_audit BEGIN SELECT RAISE(ABORT,'AUDIT_IMMUTABLE'); END;
`;
export const MIGRATION_V18_SQL = `CREATE TABLE command_center_preferences (
 principal_id TEXT PRIMARY KEY REFERENCES principals(principal_id),
 project_id TEXT NOT NULL REFERENCES projects(project_id));`;
/** Caller-token admission is a new explicit profile; historical rows retain restricted semantics. */
export const MIGRATION_V17_SQL = `
CREATE TABLE run_launches_v17 (
 run_id TEXT PRIMARY KEY REFERENCES run_intents(run_id), authorization_grant_id TEXT NOT NULL CHECK(length(authorization_grant_id)>0),
 manifest_fingerprint TEXT NOT NULL CHECK(length(manifest_fingerprint)=64), executable_sha256 TEXT NOT NULL CHECK(length(executable_sha256)=64),
 execution_identity TEXT NOT NULL CHECK(execution_identity IN ('RESTRICTED_LOW_INTEGRITY','CALLER_TOKEN')),
 security_tier TEXT NOT NULL CHECK(security_tier='PATH_CHECKS_ONLY'), committed_at TEXT NOT NULL,
 prompt_sha256 TEXT CHECK(prompt_sha256 IS NULL OR length(prompt_sha256)=64), prompt_bytes INTEGER,
 input_transport TEXT CHECK(input_transport IS NULL OR input_transport IN ('ARGV','STDIN')),
 code_inputs_sha256 TEXT CHECK(code_inputs_sha256 IS NULL OR length(code_inputs_sha256)=64),
 execution_profile TEXT NOT NULL DEFAULT 'RESTRICTED_CLI', consent_binding_json TEXT,
 CHECK((execution_identity='RESTRICTED_LOW_INTEGRITY' AND execution_profile='RESTRICTED_CLI') OR
 (execution_identity='CALLER_TOKEN' AND execution_profile='TRUSTED_INSTALLED_CLI_CALLER' AND consent_binding_json IS NOT NULL AND json_valid(consent_binding_json) AND length(consent_binding_json) BETWEEN 2 AND 8192)));
INSERT INTO run_launches_v17(run_id,authorization_grant_id,manifest_fingerprint,executable_sha256,execution_identity,security_tier,committed_at,prompt_sha256,prompt_bytes,input_transport,code_inputs_sha256)
 SELECT run_id,authorization_grant_id,manifest_fingerprint,executable_sha256,execution_identity,security_tier,committed_at,prompt_sha256,prompt_bytes,input_transport,code_inputs_sha256 FROM run_launches;
DROP TABLE run_launches;
ALTER TABLE run_launches_v17 RENAME TO run_launches;
ALTER TABLE run_outcomes ADD COLUMN observed_execution_identity TEXT CHECK(observed_execution_identity IS NULL OR observed_execution_identity IN ('RESTRICTED_LOW_INTEGRITY','CALLER_TOKEN'));
ALTER TABLE run_outcomes ADD COLUMN caller_token_verified INTEGER NOT NULL DEFAULT 0 CHECK(caller_token_verified IN (0,1));
ALTER TABLE run_outcomes ADD COLUMN output_validated INTEGER CHECK(output_validated IS NULL OR output_validated IN (0,1));
ALTER TABLE run_outcomes ADD COLUMN effects_uncertain INTEGER CHECK(effects_uncertain IS NULL OR effects_uncertain IN (0,1));
UPDATE run_outcomes SET observed_execution_identity='RESTRICTED_LOW_INTEGRITY' WHERE child_token_verified=1;
ALTER TABLE grants ADD COLUMN trusted_scope_json TEXT CHECK(trusted_scope_json IS NULL OR length(trusted_scope_json)<=8192);
CREATE TABLE return_snapshots_v17 (
 return_id TEXT PRIMARY KEY CHECK(return_id GLOB 'ret.????????????????????????????????'), run_id TEXT NOT NULL UNIQUE REFERENCES run_intents(run_id),
 principal_id TEXT NOT NULL REFERENCES principals(principal_id), project_id TEXT NOT NULL REFERENCES projects(project_id),
 text_sha256 TEXT NOT NULL CHECK(length(text_sha256)=64), text_bytes INTEGER NOT NULL CHECK(text_bytes BETWEEN 1 AND 65536),
 text_content TEXT NOT NULL CHECK(length(text_content)>0), created_at TEXT NOT NULL);
INSERT INTO return_snapshots_v17 SELECT * FROM return_snapshots;
DROP TRIGGER return_snapshots_no_update;
DROP TRIGGER return_snapshots_no_delete;
DROP TABLE return_snapshots;
ALTER TABLE return_snapshots_v17 RENAME TO return_snapshots;
CREATE TRIGGER return_snapshots_no_update BEFORE UPDATE ON return_snapshots BEGIN SELECT RAISE(ABORT,'RETURN_SNAPSHOT_IMMUTABLE'); END;
CREATE TRIGGER return_snapshots_no_delete BEFORE DELETE ON return_snapshots BEGIN SELECT RAISE(ABORT,'RETURN_SNAPSHOT_IMMUTABLE'); END;
`;
export const MIGRATION_V16_SQL = `CREATE TABLE installed_cli_registrations (tool_id TEXT PRIMARY KEY, record_json TEXT NOT NULL CHECK(length(record_json)<=524288));`;
/** C09 remains the single identity/grant/audit store. Remote rows carry no Chrome credential. */
export const MIGRATION_V14_SQL = `
CREATE TABLE principals_v14 (
 principal_id TEXT PRIMARY KEY, exact_origin TEXT, token_sha256 TEXT UNIQUE, token_expires_at TEXT,
 enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
 kind TEXT NOT NULL DEFAULT 'chrome' CHECK(kind IN ('chrome','remote')),
 issuer TEXT, subject TEXT, epoch INTEGER NOT NULL DEFAULT 0 CHECK(epoch>=0), UNIQUE(issuer,subject),
 CHECK((kind='chrome' AND exact_origin IS NOT NULL AND exact_origin LIKE 'chrome-extension://%' AND token_sha256 IS NOT NULL AND length(token_sha256)=64 AND token_expires_at IS NOT NULL AND issuer IS NULL AND subject IS NULL)
 OR (kind='remote' AND exact_origin IS NULL AND token_sha256 IS NULL AND token_expires_at IS NULL AND issuer IS NOT NULL AND subject IS NOT NULL))
);
INSERT INTO principals_v14(principal_id,exact_origin,token_sha256,token_expires_at,enabled) SELECT principal_id,exact_origin,token_sha256,token_expires_at,enabled FROM principals;
DROP TABLE principals;
ALTER TABLE principals_v14 RENAME TO principals;
ALTER TABLE grants ADD COLUMN disclosure_scope TEXT CHECK(disclosure_scope IN ('catalog','read_documentation'));
ALTER TABLE grants ADD COLUMN remote_epoch INTEGER CHECK(remote_epoch>=0);
CREATE TRIGGER gateway_grant_scope_immutable BEFORE UPDATE OF disclosure_scope,remote_epoch ON grants BEGIN SELECT RAISE(ABORT,'GRANT_SCOPE_IMMUTABLE'); END;
CREATE TABLE gateway_audit (
 sequence INTEGER PRIMARY KEY, principal_id TEXT NOT NULL REFERENCES principals(principal_id),
 operation TEXT NOT NULL CHECK(operation IN ('catalog','read_documentation','run_read','run_action','get_run','read_result','cancel_run')),
 decision TEXT NOT NULL CHECK(decision IN ('ALLOW','DENY')), content_sha256 TEXT NOT NULL CHECK(length(content_sha256)=64), occurred_at TEXT NOT NULL
);
CREATE TRIGGER gateway_audit_immutable BEFORE UPDATE ON gateway_audit BEGIN SELECT RAISE(ABORT,'AUDIT_IMMUTABLE'); END;
CREATE TRIGGER gateway_audit_no_delete BEFORE DELETE ON gateway_audit BEGIN SELECT RAISE(ABORT,'AUDIT_IMMUTABLE'); END;
`;
/** Preserve previous immutable snapshots while allowing a separately typed applied delivery. */
export const MIGRATION_V12_SQL = `
CREATE TABLE coding_results_v12 (
 result_id TEXT PRIMARY KEY CHECK (result_id GLOB 'cres.*'), run_id TEXT NOT NULL,
 principal_id TEXT NOT NULL REFERENCES principals(principal_id), proposal_id TEXT NOT NULL REFERENCES coding_proposals(proposal_id),
 text_sha256 TEXT NOT NULL CHECK(length(text_sha256)=64), text_bytes INTEGER NOT NULL CHECK(text_bytes BETWEEN 1 AND 65536),
 text_content TEXT NOT NULL, created_at TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('VERIFIED_CODING_RESULT','PROPOSAL_ONLY_UNVERIFIED','APPLIED_UNTESTED_RESULT')), UNIQUE(proposal_id,kind));
INSERT INTO coding_results_v12 SELECT result_id,run_id,principal_id,proposal_id,text_sha256,text_bytes,text_content,created_at,kind FROM coding_results;
DROP TRIGGER coding_results_immutable;
DROP TRIGGER coding_results_no_delete;
DROP TABLE coding_results;
ALTER TABLE coding_results_v12 RENAME TO coding_results;
CREATE TRIGGER coding_results_immutable BEFORE UPDATE ON coding_results BEGIN SELECT RAISE(ABORT, 'CODING_RESULT_IMMUTABLE'); END;
CREATE TRIGGER coding_results_no_delete BEFORE DELETE ON coding_results BEGIN SELECT RAISE(ABORT, 'CODING_RESULT_IMMUTABLE'); END;
`;
export const MIGRATION_V13_SQL = MIGRATION_V12_SQL.replaceAll('coding_results_v12','coding_results_v13').replace("'APPLIED_UNTESTED_RESULT'))", "'APPLIED_UNTESTED_RESULT','COMMITTED_UNTESTED_RESULT'))");
export const MIGRATION_V11_SQL = `
ALTER TABLE coding_results ADD COLUMN kind TEXT NOT NULL DEFAULT 'VERIFIED_CODING_RESULT' CHECK (kind IN ('VERIFIED_CODING_RESULT','PROPOSAL_ONLY_UNVERIFIED'));
`;
export const MIGRATION_V10_SQL = `
CREATE TABLE coding_actions (proposal_id TEXT NOT NULL REFERENCES coding_proposals(proposal_id), action TEXT NOT NULL, digest TEXT NOT NULL, started_at TEXT NOT NULL, result_json TEXT, PRIMARY KEY(proposal_id, action));
CREATE TRIGGER coding_actions_identity_immutable BEFORE UPDATE OF proposal_id, action, digest, started_at ON coding_actions BEGIN SELECT RAISE(ABORT, 'CODING_ACTION_IMMUTABLE'); END;
CREATE TRIGGER coding_actions_result_immutable BEFORE UPDATE OF result_json ON coding_actions WHEN OLD.result_json IS NOT NULL BEGIN SELECT RAISE(ABORT, 'CODING_ACTION_IMMUTABLE'); END;
CREATE TRIGGER coding_actions_no_delete BEFORE DELETE ON coding_actions BEGIN SELECT RAISE(ABORT, 'CODING_ACTION_RETAINED'); END;
`;
export const MAX_PAIRING_FAILED_ATTEMPTS = 5;

export type LifecycleStateName =
  | 'CREATED' | 'AWAITING_USER_APPROVAL' | 'QUEUED' | 'STARTING' | 'RUNNING'
  | 'WAITING_AGENT_APPROVAL' | 'CANCEL_REQUESTED' | 'COMPLETED' | 'FAILED' | 'CANCELLED' | 'UNKNOWN';

const STATE_LIST = [
  'CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED', 'STARTING', 'RUNNING',
  'WAITING_AGENT_APPROVAL', 'CANCEL_REQUESTED', 'COMPLETED', 'FAILED', 'CANCELLED', 'UNKNOWN',
];
const STATE_CHECK = STATE_LIST.map((s) => `'${s}'`).join(',');

/** Schema version 1 (SW-031). Kept verbatim so v1 databases can be created and migrated in tests. */
export const SCHEMA_V1_SQL = `
CREATE TABLE IF NOT EXISTS projects (
  project_id TEXT PRIMARY KEY CHECK (length(project_id) > 0),
  canonical_root TEXT NOT NULL UNIQUE CHECK (length(canonical_root) > 0),
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS principals (
  principal_id TEXT PRIMARY KEY,
  exact_origin TEXT NOT NULL CHECK (exact_origin LIKE 'chrome-extension://%'),
  token_sha256 TEXT NOT NULL UNIQUE CHECK (length(token_sha256) = 64),
  token_expires_at TEXT NOT NULL,
  enabled INTEGER NOT NULL CHECK (enabled IN (0,1))
);
CREATE TABLE IF NOT EXISTS grants (
  grant_id TEXT PRIMARY KEY,
  principal_id TEXT NOT NULL REFERENCES principals(principal_id),
  project_id TEXT NOT NULL REFERENCES projects(project_id),
  plugin_id TEXT NOT NULL,
  operation_id TEXT NOT NULL,
  max_effect_class TEXT NOT NULL CHECK (max_effect_class IN ('read','write_project','external_network','destructive')),
  expires_at TEXT NOT NULL,
  requires_confirmation INTEGER NOT NULL CHECK (requires_confirmation IN (0,1))
);
CREATE INDEX IF NOT EXISTS grants_lookup ON grants(principal_id, project_id, plugin_id, operation_id);
CREATE TABLE IF NOT EXISTS pairing_challenges (
  challenge_id TEXT PRIMARY KEY,
  exact_origin TEXT NOT NULL CHECK (exact_origin LIKE 'chrome-extension://%'),
  code_sha256 TEXT NOT NULL CHECK (length(code_sha256) = 64),
  expires_at TEXT NOT NULL,
  failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
  consumed_at TEXT
);
CREATE TABLE IF NOT EXISTS run_intents (
  run_id TEXT PRIMARY KEY,
  principal_id TEXT NOT NULL REFERENCES principals(principal_id),
  request_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  request_fingerprint TEXT NOT NULL CHECK (length(request_fingerprint) = 64),
  project_id TEXT NOT NULL REFERENCES projects(project_id),
  plugin_id TEXT NOT NULL,
  operation_id TEXT NOT NULL,
  prompt_text TEXT NOT NULL,
  lifecycle_state TEXT NOT NULL CHECK (lifecycle_state IN (${STATE_CHECK})),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (principal_id, request_id),
  UNIQUE (principal_id, idempotency_key)
);
CREATE TABLE IF NOT EXISTS run_events (
  run_id TEXT NOT NULL REFERENCES run_intents(run_id),
  sequence_no INTEGER NOT NULL CHECK (sequence_no >= 1),
  state TEXT NOT NULL CHECK (state IN (${STATE_CHECK})),
  occurred_at TEXT NOT NULL,
  reason TEXT,
  PRIMARY KEY (run_id, sequence_no)
);
`;

/** Additive migration 1 -> 2 (SW-032): one-time trusted approval challenges. */
export const MIGRATION_V2_SQL = `
CREATE TABLE approval_challenges (
  approval_id TEXT PRIMARY KEY CHECK (length(approval_id) >= 16),
  run_id TEXT NOT NULL REFERENCES run_intents(run_id),
  principal_id TEXT NOT NULL REFERENCES principals(principal_id),
  code_sha256 TEXT NOT NULL CHECK (length(code_sha256) = 64),
  request_fingerprint TEXT NOT NULL CHECK (length(request_fingerprint) = 64),
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX approval_challenges_run_idx ON approval_challenges(run_id);
`;

/**
 * Additive migration 2 -> 3 (SW-051): execution evidence. A run has at most ONE launch record (primary key), committed in the same
 * transaction as QUEUED -> STARTING and before any process can exist, so an uncertain run can never be relaunched. Output events,
 * the outcome and Git observations reference it. Agent text is stored as untrusted data; no secret, bearer or path of the database is
 * ever part of a row written here.
 */
export const MIGRATION_V3_SQL = `
CREATE TABLE run_launches (
  run_id TEXT PRIMARY KEY REFERENCES run_intents(run_id),
  authorization_grant_id TEXT NOT NULL CHECK (length(authorization_grant_id) > 0),
  manifest_fingerprint TEXT NOT NULL CHECK (length(manifest_fingerprint) = 64),
  executable_sha256 TEXT NOT NULL CHECK (length(executable_sha256) = 64),
  execution_identity TEXT NOT NULL CHECK (execution_identity IN ('RESTRICTED_LOW_INTEGRITY')),
  security_tier TEXT NOT NULL CHECK (security_tier = 'PATH_CHECKS_ONLY'),
  committed_at TEXT NOT NULL
);
CREATE TABLE run_output_events (
  run_id TEXT NOT NULL REFERENCES run_launches(run_id),
  sequence_no INTEGER NOT NULL CHECK (sequence_no >= 1),
  event_id TEXT NOT NULL UNIQUE,
  event_kind TEXT NOT NULL,
  payload_json TEXT NOT NULL CHECK (length(payload_json) <= 65536),
  native_session_id TEXT,
  occurred_at TEXT NOT NULL,
  PRIMARY KEY (run_id, sequence_no)
);
CREATE TABLE run_outcomes (
  run_id TEXT PRIMARY KEY REFERENCES run_launches(run_id),
  process_outcome TEXT NOT NULL,
  process_launched INTEGER NOT NULL CHECK (process_launched IN (0,1)),
  exit_code INTEGER,
  tree_terminated INTEGER CHECK (tree_terminated IN (0,1)),
  child_token_verified INTEGER NOT NULL CHECK (child_token_verified IN (0,1)),
  stdout_sha256 TEXT,
  stdout_bytes INTEGER,
  stdout_truncated INTEGER CHECK (stdout_truncated IN (0,1)),
  stderr_bytes INTEGER,
  stderr_truncated INTEGER CHECK (stderr_truncated IN (0,1)),
  duration_ms INTEGER,
  final_message TEXT CHECK (final_message IS NULL OR length(final_message) <= 8192),
  validation_status TEXT NOT NULL CHECK (validation_status IN ('PASS','NEEDS_CORRECTION','BLOCKED','NOT_VERIFIED')),
  cancellation_racing INTEGER NOT NULL CHECK (cancellation_racing IN (0,1)),
  recorded_at TEXT NOT NULL
);
CREATE TABLE git_observations (
  run_id TEXT NOT NULL REFERENCES run_intents(run_id),
  phase TEXT NOT NULL CHECK (phase IN ('BEFORE','AFTER')),
  status TEXT NOT NULL CHECK (status IN ('OBSERVED','FAILED')),
  failure_code TEXT,
  branch TEXT,
  head_commit TEXT CHECK (head_commit IS NULL OR length(head_commit) = 40),
  clean INTEGER CHECK (clean IN (0,1)),
  dirty_json TEXT,
  untracked_json TEXT,
  observed_at TEXT NOT NULL,
  PRIMARY KEY (run_id, phase)
);
`;

/**
 * Additive migration 3 -> 4 (SW-052): the approved prompt becomes an immutable, digest-bound snapshot. run_intents is deliberately NOT
 * altered. Existing rows are backfilled by the constructor (SQLite has no SHA-256). The triggers make the stored prompt text and its
 * snapshot immutable at the database level, so the digest recorded at acceptance is the digest verified at launch. The launch record
 * gains the prompt digest/length, the input transport actually used and the pinned code-input digest; the outcome gains the stdin status.
 */
export const MIGRATION_V4_SQL = `
CREATE TABLE prompt_snapshots (
  run_id TEXT PRIMARY KEY REFERENCES run_intents(run_id),
  prompt_sha256 TEXT NOT NULL CHECK (length(prompt_sha256) = 64),
  prompt_bytes INTEGER NOT NULL CHECK (prompt_bytes > 0),
  created_at TEXT NOT NULL
);
CREATE TRIGGER prompt_snapshots_no_update BEFORE UPDATE ON prompt_snapshots BEGIN SELECT RAISE(ABORT, 'PROMPT_SNAPSHOT_IMMUTABLE'); END;
CREATE TRIGGER prompt_snapshots_no_delete BEFORE DELETE ON prompt_snapshots BEGIN SELECT RAISE(ABORT, 'PROMPT_SNAPSHOT_IMMUTABLE'); END;
CREATE TRIGGER run_intents_prompt_immutable BEFORE UPDATE OF prompt_text ON run_intents BEGIN SELECT RAISE(ABORT, 'PROMPT_IMMUTABLE'); END;
ALTER TABLE run_launches ADD COLUMN prompt_sha256 TEXT CHECK (prompt_sha256 IS NULL OR length(prompt_sha256) = 64);
ALTER TABLE run_launches ADD COLUMN prompt_bytes INTEGER;
ALTER TABLE run_launches ADD COLUMN input_transport TEXT CHECK (input_transport IS NULL OR input_transport IN ('ARGV','STDIN'));
ALTER TABLE run_launches ADD COLUMN code_inputs_sha256 TEXT CHECK (code_inputs_sha256 IS NULL OR length(code_inputs_sha256) = 64);
ALTER TABLE run_outcomes ADD COLUMN stdin_status TEXT CHECK (stdin_status IS NULL OR stdin_status IN ('NOT_REQUESTED','NOT_ATTEMPTED','DELIVERED_EOF','EARLY_EXIT','ERROR'));
ALTER TABLE run_outcomes ADD COLUMN stdin_bytes_written INTEGER;
`;

/**
 * Additive migration 4 -> 5 (SW-058, B05): the immutable final-text return snapshot of ONE completed run (UNIQUE run_id). Rows can be inserted once and are
 * then undeletable and unupdatable at the database level; the digest is checked again on every read. Existing tables are not altered.
 */
export const MIGRATION_V5_SQL = `
CREATE TABLE return_snapshots (
  return_id TEXT PRIMARY KEY CHECK (return_id GLOB 'ret.????????????????????????????????'),
  run_id TEXT NOT NULL UNIQUE REFERENCES run_intents(run_id),
  principal_id TEXT NOT NULL REFERENCES principals(principal_id),
  project_id TEXT NOT NULL REFERENCES projects(project_id),
  text_sha256 TEXT NOT NULL CHECK (length(text_sha256) = 64),
  text_bytes INTEGER NOT NULL CHECK (text_bytes BETWEEN 1 AND 16384),
  text_content TEXT NOT NULL CHECK (length(text_content) > 0),
  created_at TEXT NOT NULL
);
CREATE TRIGGER return_snapshots_no_update BEFORE UPDATE ON return_snapshots BEGIN SELECT RAISE(ABORT, 'RETURN_SNAPSHOT_IMMUTABLE'); END;
CREATE TRIGGER return_snapshots_no_delete BEFORE DELETE ON return_snapshots BEGIN SELECT RAISE(ABORT, 'RETURN_SNAPSHOT_IMMUTABLE'); END;
`;

/**
 * Additive migration 5 -> 6 (SW-060): operator-provisioned operations. NON-SECRET configuration only: which reviewed profile, which absolute executable and
 * code inputs, and the digests the operator saw when provisioning. The row is data, not authority: every start and every launch re-verifies the files against it,
 * and a failed re-verification disables the row for good (it is never re-enabled automatically). No prompt, token or credential is ever stored here.
 */
export const MIGRATION_V6_SQL = `
CREATE TABLE provisioned_operations (
  plugin_id TEXT NOT NULL CHECK (length(plugin_id) > 0),
  operation_id TEXT NOT NULL CHECK (length(operation_id) > 0),
  profile_id TEXT NOT NULL CHECK (length(profile_id) > 0),
  executable_path TEXT NOT NULL CHECK (length(executable_path) > 0),
  executable_sha256 TEXT NOT NULL CHECK (length(executable_sha256) = 64),
  code_inputs_json TEXT NOT NULL,
  code_inputs_sha256 TEXT CHECK (code_inputs_sha256 IS NULL OR length(code_inputs_sha256) = 64),
  manifest_fingerprint TEXT NOT NULL CHECK (length(manifest_fingerprint) = 64),
  enabled INTEGER NOT NULL CHECK (enabled IN (0,1)),
  disabled_reason TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (plugin_id, operation_id)
);
`;

/**
 * Additive migration 6 -> 7 (SW-062 integrated automation). Existing tables keep every row and meaning:
 *  - installations: ONE revocable per-user trust record per extension identity; the native bootstrap host proves it with a secret whose SHA-256 only is
 *    stored here. Its principal is the stable owner of grants and runs; only that principal's short-lived bearer rotates.
 *  - grants.consent_mode: LOCAL_CONFIRM (every pre-SW-062 grant: unchanged behaviour) or RUN_CLICK (set ONLY by trusted local setup, ONLY for verified
 *    'read' operations: the user's own Run click is the per-run consent). The CHECK makes RUN_CLICK on any other effect class unrepresentable.
 *  - capture_snapshots: the user-gesture selection, ENCRYPTED (AES-256-GCM, key protected by Windows DPAPI CurrentUser); only digests and ids are
 *    clear text. TTL-bounded; one capture can feed exactly one run (consumed_run_id UNIQUE).
 *  - return_targets / return_receipts: the return state machine (separate from the run lifecycle). Targets are encrypted like captures. Append-only.
 *  - workflow_preferences: the user's default approved operation (non-secret).
 */
export const MIGRATION_V7_SQL = `
CREATE TABLE installations (
  installation_id TEXT PRIMARY KEY CHECK (installation_id GLOB 'inst.*'),
  principal_id TEXT NOT NULL UNIQUE REFERENCES principals(principal_id),
  extension_origin TEXT NOT NULL CHECK (extension_origin LIKE 'chrome-extension://%'),
  secret_sha256 TEXT NOT NULL CHECK (length(secret_sha256) = 64),
  failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
  sessions_issued INTEGER NOT NULL DEFAULT 0 CHECK (sessions_issued >= 0),
  created_at TEXT NOT NULL,
  revoked_at TEXT
);
ALTER TABLE grants ADD COLUMN consent_mode TEXT NOT NULL DEFAULT 'LOCAL_CONFIRM' CHECK (consent_mode IN ('LOCAL_CONFIRM','RUN_CLICK'));
CREATE TRIGGER grants_run_click_read_only_insert BEFORE INSERT ON grants WHEN NEW.consent_mode = 'RUN_CLICK' AND NEW.max_effect_class <> 'read' BEGIN SELECT RAISE(ABORT, 'RUN_CLICK_READ_ONLY'); END;
CREATE TRIGGER grants_consent_immutable BEFORE UPDATE OF consent_mode, max_effect_class ON grants BEGIN SELECT RAISE(ABORT, 'GRANT_SCOPE_IMMUTABLE'); END;
CREATE TABLE capture_snapshots (
  capture_id TEXT PRIMARY KEY CHECK (capture_id GLOB 'cap.????????????????????????????????'),
  principal_id TEXT NOT NULL REFERENCES principals(principal_id),
  text_sha256 TEXT NOT NULL CHECK (length(text_sha256) = 64),
  text_bytes INTEGER NOT NULL CHECK (text_bytes BETWEEN 1 AND 32768),
  sealed BLOB NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_run_id TEXT UNIQUE REFERENCES run_intents(run_id),
  consent_mode TEXT CHECK (consent_mode IS NULL OR consent_mode IN ('LOCAL_CONFIRM','RUN_CLICK')),
  dismissed_at TEXT
);
CREATE INDEX capture_snapshots_principal ON capture_snapshots(principal_id, created_at);
CREATE TABLE return_targets (
  return_id TEXT NOT NULL REFERENCES return_snapshots(return_id),
  sequence_no INTEGER NOT NULL CHECK (sequence_no >= 1),
  reason TEXT NOT NULL CHECK (reason IN ('ORIGIN','USER_REBIND')),
  sealed BLOB NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (return_id, sequence_no)
);
CREATE TABLE return_receipts (
  return_id TEXT NOT NULL REFERENCES return_snapshots(return_id),
  sequence_no INTEGER NOT NULL CHECK (sequence_no >= 1),
  state TEXT NOT NULL CHECK (state IN ('RETURN_READY','INSERTED_UNSENT','RETURN_STALE','INSERT_FAILED')),
  code TEXT,
  editor TEXT CHECK (editor IS NULL OR editor IN ('TEXTAREA','CONTENTEDITABLE','PROSEMIRROR')),
  created_at TEXT NOT NULL,
  PRIMARY KEY (return_id, sequence_no)
);
CREATE TRIGGER return_receipts_no_update BEFORE UPDATE ON return_receipts BEGIN SELECT RAISE(ABORT, 'RETURN_RECEIPT_APPEND_ONLY'); END;
CREATE TRIGGER return_targets_no_update BEFORE UPDATE ON return_targets BEGIN SELECT RAISE(ABORT, 'RETURN_TARGET_APPEND_ONLY'); END;
CREATE TABLE workflow_preferences (
  principal_id TEXT PRIMARY KEY REFERENCES principals(principal_id),
  project_id TEXT NOT NULL,
  plugin_id TEXT NOT NULL,
  operation_id TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
`;

/**
 * Additive migration 7 -> 8 (SW-068): EXECUTION EVIDENCE. One header row per launched run is written BEFORE any external process exists (fail closed when it cannot be),
 * and every later lifecycle step, bounded redacted stdout/stderr line and parser problem is appended as its own committed row, so a crash, timeout or daemon restart keeps
 * everything recorded so far. Rows hold REDACTED, bounded text only (see evidenceRedaction.ts); retention is enforced by purgeExecutionEvidence.
 */
export const MIGRATION_V8_SQL = `
CREATE TABLE execution_evidence (
  run_id TEXT PRIMARY KEY REFERENCES run_intents(run_id),
  correlation_id TEXT NOT NULL UNIQUE CHECK (correlation_id GLOB 'corr.*'),
  created_at TEXT NOT NULL,
  driver TEXT NOT NULL,
  output_profile TEXT,
  plugin_id TEXT NOT NULL,
  operation_id TEXT NOT NULL,
  executable_sha256 TEXT NOT NULL CHECK (length(executable_sha256) = 64),
  manifest_fingerprint TEXT NOT NULL,
  config_json TEXT NOT NULL CHECK (length(config_json) <= 4096),
  last_stage TEXT NOT NULL,
  classification_json TEXT CHECK (classification_json IS NULL OR length(classification_json) <= 2048),
  finalized_at TEXT
);
CREATE TABLE execution_evidence_events (
  run_id TEXT NOT NULL REFERENCES execution_evidence(run_id),
  seq INTEGER NOT NULL CHECK (seq >= 1),
  ts TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('LIFECYCLE','STDOUT','STDERR','PARSER','NOTE')),
  stage TEXT,
  data TEXT NOT NULL CHECK (length(data) <= 1024),
  truncated INTEGER NOT NULL CHECK (truncated IN (0,1)),
  PRIMARY KEY (run_id, seq)
);
CREATE TRIGGER execution_evidence_events_no_update BEFORE UPDATE ON execution_evidence_events BEGIN SELECT RAISE(ABORT, 'EVIDENCE_EVENT_APPEND_ONLY'); END;
CREATE TABLE execution_telemetry_probe (token TEXT PRIMARY KEY, written_at TEXT NOT NULL);
`;

/** Infrastructure tunnel evidence shares the existing recorder, without inventing tool runs.
 * Tool subjects retain their FK through a generated column; old immutable events copy verbatim. */
export const MIGRATION_V15_SQL = `
CREATE TABLE sw106_evidence_backup AS SELECT * FROM execution_evidence;
CREATE TABLE sw106_events_backup AS SELECT * FROM execution_evidence_events;
DROP TABLE execution_evidence_events;
DROP TABLE execution_evidence;
` + MIGRATION_V8_SQL.replace('run_id TEXT PRIMARY KEY REFERENCES run_intents(run_id),', `run_id TEXT PRIMARY KEY,
  subject_kind TEXT NOT NULL DEFAULT 'TOOL' CHECK (subject_kind IN ('TOOL','TUNNEL') AND (subject_kind='TOOL' OR (run_id GLOB 'service.tunnel.*' AND plugin_id='infrastructure.tunnel'))),
  tool_run_id TEXT GENERATED ALWAYS AS (CASE WHEN subject_kind='TOOL' THEN run_id ELSE NULL END) VIRTUAL REFERENCES run_intents(run_id),`)
  .replace('CREATE TABLE execution_telemetry_probe (token TEXT PRIMARY KEY, written_at TEXT NOT NULL);','') + `
INSERT INTO execution_evidence (run_id,correlation_id,created_at,driver,output_profile,plugin_id,operation_id,executable_sha256,manifest_fingerprint,config_json,last_stage,classification_json,finalized_at)
 SELECT * FROM sw106_evidence_backup;
INSERT INTO execution_evidence_events SELECT * FROM sw106_events_backup;
DROP TABLE sw106_events_backup;
DROP TABLE sw106_evidence_backup;
`;

export interface ExecutionEvidenceHeader {
  runId: string; correlationId: string; createdAt: string; driver: string; outputProfile: string | null; pluginId: string; operationId: string;
  executableSha256: string; manifestFingerprint: string; configJson: string; lastStage: string; classificationJson: string | null; finalizedAt: string | null;
}
export interface ExecutionEvidenceEventRow { seq: number; ts: string; kind: string; stage: string | null; data: string; truncated: boolean }

export type ConsentModeName = 'LOCAL_CONFIRM' | 'RUN_CLICK';

export interface InstallationRow {
  installationId: string;
  principalId: string;
  extensionOrigin: string;
  secretSha256: string;
  failedAttempts: number;
  sessionsIssued: number;
  createdAt: string;
  revokedAt: string | null;
}

export interface CaptureRow {
  captureId: string;
  principalId: string;
  sha256: string;
  bytes: number;
  sealed: Uint8Array;
  createdAt: string;
  expiresAt: string;
  consumedRunId: string | null;
  consentMode: ConsentModeName | null;
  dismissedAt: string | null;
}

export interface ActiveGrantRow {
  grantId: string; projectId: string; pluginId: string; operationId: string; maxEffectClass: string; expiresAt: string; consentMode: ConsentModeName;
}

export type ReturnStateName = 'RETURN_READY' | 'INSERTED_UNSENT' | 'RETURN_STALE' | 'INSERT_FAILED';

export interface ProvisionedOperationRow {
  pluginId: string;
  operationId: string;
  profileId: string;
  executablePath: string;
  executableSha256: string;
  codeInputs: readonly string[];
  /** Digest over the pinned code-bearing inputs as the operator saw them (null when the profile has none). */
  codeInputsSha256: string | null;
  manifestFingerprint: string;
  enabled: boolean;
  disabledReason: string | null;
  createdAt: string;
}

export interface ReturnSnapshotRow {
  returnId: string;
  runId: string;
  projectId: string;
  text: string;
  sha256: string;
  bytes: number;
  createdAt: string;
}

/** C08 policy answer, computed by the artifacts owner from committed evidence; the ledger only stores and verifies. */
export type ReturnDecision = { kind: 'REFUSE'; code: string } | { kind: 'SNAPSHOT'; text: string; returnId: string };

export type ReturnPrepareResult =
  | { kind: 'NOT_FOUND' }
  | { kind: 'REFUSED'; code: string }
  | { kind: 'CONFLICT'; code: string }
  | { kind: 'OK'; snapshot: ReturnSnapshotRow; duplicate: boolean };

export type GitObservationRow =
  | { status: 'OBSERVED'; branch: string; headCommit: string; clean: boolean; dirtyFiles: readonly string[]; untrackedFiles: readonly string[]; observedAt: string }
  | { status: 'FAILED'; failureCode: string; observedAt: string };

export interface LaunchRecordInput {
  authorizationGrantId: string;
  manifestFingerprint: string;
  executableSha256: string;
  executionIdentity: 'RESTRICTED_LOW_INTEGRITY' | 'CALLER_TOKEN';
  executionProfile?: 'RESTRICTED_CLI' | 'TRUSTED_INSTALLED_CLI_CALLER';
  consentBindingJson?: string;
  securityTier: 'PATH_CHECKS_ONLY';
  /** SW-052 (all optional so SW-051-shaped callers still work; the executor always supplies them). */
  promptSha256?: string;
  promptBytes?: number;
  inputTransport?: 'ARGV' | 'STDIN';
  codeInputsSha256?: string | null;
}

export interface OutputEventRow {
  eventId: string;
  eventKind: string;
  payload: Readonly<Record<string, unknown>>;
  nativeSessionId?: string;
  occurredAt: string;
}

export interface RunOutcomeInput {
  processOutcome: string;
  processLaunched: boolean;
  exitCode: number | null;
  treeTerminated: boolean | null;
  childTokenVerified: boolean;
  observedExecutionIdentity?: 'RESTRICTED_LOW_INTEGRITY' | 'CALLER_TOKEN' | null;
  callerTokenVerified?: boolean;
  outputValidated?: boolean;
  effectsUncertain?: boolean;
  stdoutSha256: string | null;
  stdoutBytes: number | null;
  stdoutTruncated: boolean | null;
  stderrBytes: number | null;
  stderrTruncated: boolean | null;
  durationMs: number | null;
  finalMessage: string | null;
  validationStatus: 'PASS' | 'NEEDS_CORRECTION' | 'BLOCKED' | 'NOT_VERIFIED';
  cancellationRacing: boolean;
  /** SW-052 */
  stdinStatus?: 'NOT_REQUESTED' | 'NOT_ATTEMPTED' | 'DELIVERED_EOF' | 'EARLY_EXIT' | 'ERROR' | null;
  stdinBytesWritten?: number | null;
}

export interface RunExecutionInput {
  run: RunDetail;
  promptText: string;
  /** SW-052: digest recorded at acceptance (immutable snapshot); undefined if the run has none (fail closed at launch). */
  promptSnapshotSha256?: string;
  promptSnapshotBytes?: number;
  idempotencyKey: string;
  projectRoot: string;
}

/** Context handed to a launch decision, evaluated INSIDE the BEGIN IMMEDIATE transaction on committed rows. */
export interface LaunchContext {
  run: RunDetail;
  /** SW-052: SHA-256 of the prompt text as stored NOW, and the digest/length of the immutable acceptance-time snapshot (undefined if none). */
  storedPromptSha256: string;
  promptSnapshot: { sha256: string; bytes: number } | undefined;
  alreadyLaunched: boolean;
  otherActiveRunsOnProject: number;
}

export type LaunchDecision =
  | { kind: 'REJECT'; code: string }
  | { kind: 'FAIL'; states: ReadonlyArray<{ state: LifecycleStateName; reason: string }>; gitBefore?: GitObservationRow }
  | { kind: 'LAUNCH'; states: ReadonlyArray<{ state: LifecycleStateName; reason: string }>; launch: LaunchRecordInput; gitBefore: GitObservationRow };

export type LaunchCommitResult =
  | { kind: 'NOT_FOUND' }
  | { kind: 'REJECTED'; code: string }
  | { kind: 'FAILED'; run: RunRow }
  | { kind: 'LAUNCH_COMMITTED'; run: RunRow };

export type OutcomeDecision =
  | { kind: 'REJECT'; code: string }
  | { kind: 'APPLY'; states: ReadonlyArray<{ state: LifecycleStateName; reason: string }>; outcome: RunOutcomeInput; events: readonly OutputEventRow[]; gitAfter?: GitObservationRow };

export interface RunEvidence {
  lifecycle: Array<{ sequenceNo: number; state: LifecycleStateName; reason: string | null; occurredAt: string }>;
  launch: (LaunchRecordInput & { committedAt: string }) | undefined;
  promptSnapshot: { sha256: string; bytes: number } | undefined;
  outputEvents: Array<{ sequenceNo: number; eventId: string; eventKind: string; payload: Record<string, unknown>; nativeSessionId: string | null }>;
  outcome: (RunOutcomeInput & { recordedAt: string }) | undefined;
  git: { before: GitObservationRow | undefined; after: GitObservationRow | undefined };
}

const ACTIVE_STATES = ['STARTING', 'RUNNING', 'WAITING_AGENT_APPROVAL', 'CANCEL_REQUESTED'];

export interface RunDetail extends RunRow {
  fingerprint: string;
  projectId: string;
  pluginId: string;
  operationId: string;
}

export interface ApprovalRow {
  approvalId: string;
  runId: string;
  principalId: string;
  codeSha256: string;
  fingerprint: string;
  expiresAt: string;
  consumedAt: string | null;
}

export type DecisionPlan =
  | { kind: 'APPLY'; states: ReadonlyArray<{ state: LifecycleStateName; reason: string }>; consumeApproval?: boolean }
  | { kind: 'REPLAY' }
  | { kind: 'REJECT'; code: string };

export type DecisionResult =
  | { kind: 'NOT_FOUND' }
  | { kind: 'APPLIED'; run: RunRow }
  | { kind: 'REPLAY'; run: RunRow }
  | { kind: 'REJECTED'; code: string };

export interface PrincipalRow {
  principalId: string;
  exactOrigin: string;
  tokenExpiresAt: string;
  enabled: boolean;
}

export interface GrantRow {
  grantId: string;
  maxEffectClass: string;
  expiresAt: string;
  requiresConfirmation: boolean;
  /** SW-062 (schema 7). */
  consentMode?: ConsentModeName;
}

export interface RunRow {
  runId: string;
  principalId: string;
  lifecycleState: LifecycleStateName;
  createdAt: string;
  updatedAt: string;
}

export interface ReserveIntentInput {
  runId: string;
  principalId: string;
  requestId: string;
  idempotencyKey: string;
  fingerprint: string;
  projectId: string;
  pluginId: string;
  operationId: string;
  promptText: string;
  /** Ordered states; first is initial (CREATED), last is the resulting current state. */
  states: ReadonlyArray<{ state: LifecycleStateName; reason: string }>;
  nowIso: string;
}

export type ReserveIntentResult =
  | { kind: 'CREATED'; run: RunRow }
  | { kind: 'DUPLICATE'; run: RunRow }
  | { kind: 'CONFLICT' };

export type RedeemResult = 'OK' | 'INVALID' | 'EXPIRED' | 'LOCKED' | 'USED' | 'ORIGIN';

/**
 * Schema version 9 (SW-080): the coding workflow's durable state. Three tables, all owned here (C09):
 *   coding_grants   - one row per scoped authority (INSPECT, PROPOSE, APPLY, TEST, GIT_READ, COMMIT). A grant is bound to a principal, a project, ONE run, ONE operation and its matching effect class;
 *                     it expires, can be revoked, and (for APPLY and COMMIT) is single-use. No operation implies another.
 *   coding_proposals- an immutable change proposal (canonical JSON + digest) bound to a run and a project snapshot. Only its status moves, along an explicit lifecycle.
 *   coding_events   - append-only, hash-chained decision and lifecycle evidence. Rows can be neither updated nor deleted.
 */
export const MIGRATION_V9_SQL = `
CREATE TABLE coding_grants (
  grant_id TEXT PRIMARY KEY CHECK (grant_id GLOB 'cgrant.*'),
  principal_id TEXT NOT NULL REFERENCES principals(principal_id),
  project_id TEXT NOT NULL REFERENCES projects(project_id),
  run_id TEXT NOT NULL CHECK (length(run_id) BETWEEN 5 AND 200),
  operation TEXT NOT NULL CHECK (operation IN ('INSPECT','PROPOSE','APPLY','TEST','GIT_READ','COMMIT')),
  effect_class TEXT NOT NULL CHECK (effect_class IN ('read','propose','write_project','execute','git_commit')),
  scope_json TEXT NOT NULL CHECK (length(scope_json) <= 2048),
  single_use INTEGER NOT NULL CHECK (single_use IN (0,1)),
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  revoked_at TEXT,
  CHECK ((operation IN ('INSPECT','GIT_READ') AND effect_class = 'read') OR (operation = 'PROPOSE' AND effect_class = 'propose') OR (operation = 'APPLY' AND effect_class = 'write_project')
    OR (operation = 'TEST' AND effect_class = 'execute') OR (operation = 'COMMIT' AND effect_class = 'git_commit')),
  CHECK (operation NOT IN ('APPLY','COMMIT') OR single_use = 1)
);
CREATE INDEX coding_grants_lookup ON coding_grants (principal_id, project_id, run_id, operation);
CREATE TABLE coding_proposals (
  proposal_id TEXT PRIMARY KEY CHECK (proposal_id GLOB 'prop.*'),
  run_id TEXT NOT NULL,
  project_id TEXT NOT NULL REFERENCES projects(project_id),
  principal_id TEXT NOT NULL REFERENCES principals(principal_id),
  digest TEXT NOT NULL CHECK (length(digest) = 64),
  base_head TEXT NOT NULL CHECK (length(base_head) BETWEEN 7 AND 64),
  canonical_json TEXT NOT NULL CHECK (length(canonical_json) <= 524288),
  effect_json TEXT NOT NULL CHECK (length(effect_json) <= 4096),
  status TEXT NOT NULL CHECK (status IN ('SUBMITTED','APPROVED','REJECTED','APPLYING','APPLIED','APPLY_UNCERTAIN','ROLLED_BACK','ROLLBACK_INCOMPLETE','COMMITTED')),
  created_at TEXT NOT NULL,
  status_at TEXT NOT NULL,
  UNIQUE (run_id, digest)
);
CREATE TRIGGER coding_proposals_immutable BEFORE UPDATE OF proposal_id, run_id, project_id, principal_id, digest, base_head, canonical_json, effect_json, created_at ON coding_proposals
  BEGIN SELECT RAISE(ABORT, 'PROPOSAL_IMMUTABLE'); END;
CREATE TRIGGER coding_proposals_no_delete BEFORE DELETE ON coding_proposals BEGIN SELECT RAISE(ABORT, 'PROPOSAL_RETAINED'); END;
CREATE TABLE coding_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  at TEXT NOT NULL,
  run_id TEXT NOT NULL,
  subject_kind TEXT NOT NULL CHECK (subject_kind IN ('GRANT','PROPOSAL','APPLY','TEST','GIT','COMMIT')),
  subject_id TEXT NOT NULL,
  event TEXT NOT NULL CHECK (length(event) <= 64),
  decision TEXT CHECK (decision IS NULL OR decision IN ('ALLOWED','DENIED')),
  detail_json TEXT NOT NULL CHECK (length(detail_json) <= 2048),
  prev_sha256 TEXT NOT NULL CHECK (length(prev_sha256) = 64),
  record_sha256 TEXT NOT NULL CHECK (length(record_sha256) = 64)
);
CREATE TABLE coding_results (
  result_id TEXT PRIMARY KEY CHECK (result_id GLOB 'cres.*'),
  run_id TEXT NOT NULL,
  principal_id TEXT NOT NULL REFERENCES principals(principal_id),
  proposal_id TEXT NOT NULL UNIQUE REFERENCES coding_proposals(proposal_id),
  text_sha256 TEXT NOT NULL CHECK (length(text_sha256) = 64),
  text_bytes INTEGER NOT NULL CHECK (text_bytes BETWEEN 1 AND 65536),
  text_content TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TRIGGER coding_results_immutable BEFORE UPDATE ON coding_results BEGIN SELECT RAISE(ABORT, 'CODING_RESULT_IMMUTABLE'); END;
CREATE TRIGGER coding_results_no_delete BEFORE DELETE ON coding_results BEGIN SELECT RAISE(ABORT, 'CODING_RESULT_IMMUTABLE'); END;
CREATE TRIGGER coding_events_no_update BEFORE UPDATE ON coding_events BEGIN SELECT RAISE(ABORT, 'CODING_EVENT_APPEND_ONLY'); END;
CREATE TRIGGER coding_events_no_delete BEFORE DELETE ON coding_events BEGIN SELECT RAISE(ABORT, 'CODING_EVENT_APPEND_ONLY'); END;
`;

export type CodingOperationName = 'INSPECT' | 'PROPOSE' | 'APPLY' | 'TEST' | 'GIT_READ' | 'COMMIT';
export type CodingEffectClassName = 'read' | 'propose' | 'write_project' | 'execute' | 'git_commit';
export type CodingProposalStatus = 'SUBMITTED' | 'APPROVED' | 'REJECTED' | 'APPLYING' | 'APPLIED' | 'APPLY_UNCERTAIN' | 'ROLLED_BACK' | 'ROLLBACK_INCOMPLETE' | 'COMMITTED';
export interface CodingGrantRow {
  grantId: string; principalId: string; projectId: string; runId: string; operation: CodingOperationName; effectClass: CodingEffectClassName; scopeJson: string; singleUse: boolean;
  createdAt: string; expiresAt: string; consumedAt: string | null; revokedAt: string | null;
}
export interface CodingProposalRow {
  proposalId: string; runId: string; projectId: string; principalId: string; digest: string; baseHead: string; canonicalJson: string; effectJson: string; status: CodingProposalStatus; createdAt: string; statusAt: string;
}
export interface CodingResultRow { resultId: string; runId: string; principalId: string; proposalId: string; sha256: string; bytes: number; text: string; createdAt: string; kind: CodingResultKindV1 }
export interface CodingEventRow { seq: number; at: string; runId: string; subjectKind: string; subjectId: string; event: string; decision: 'ALLOWED' | 'DENIED' | null; detailJson: string; prevSha256: string; recordSha256: string }
export const CODING_CHAIN_GENESIS = sha256HexLocal('coding-events:genesis');
function sha256HexLocal(s: string): string { return createHash('sha256').update(s).digest('hex'); }

export const sha256Hex = (data: string | Buffer): string =>
  createHash('sha256').update(data).digest('hex');

function digestEquals(aHex: string, bHex: string): boolean {
  const a = Buffer.from(aHex, 'hex');
  const b = Buffer.from(bHex, 'hex');
  return a.length === b.length && a.length > 0 && timingSafeEqual(a, b);
}

export class SqliteLedger {
  installedCliRegistrations(): InstalledCliRegistration[] {
    return (this.db.prepare('SELECT record_json FROM installed_cli_registrations ORDER BY tool_id LIMIT 256').all() as {record_json:string}[]).map(r=>InstalledCliRegistrationSchema.parse(JSON.parse(r.record_json)));
  }
  insertInstalledCliRegistration(value: InstalledCliRegistration): void {
    const record=InstalledCliRegistrationSchema.parse(value);
    this.db.prepare('INSERT INTO installed_cli_registrations(tool_id,record_json) VALUES(?,?)').run(record.toolId,JSON.stringify(record));
  }
  setInstalledCliState(toolId:string, state:'REVIEWED'|'DISABLED'|'REVOKED'): void {
    this.immediate(()=>{
      const record=this.installedCliRegistrations().find(r=>r.toolId===toolId);
      if(!record || record.state==='REVOKED')throw new Error('REGISTRATION_REFUSED');
      this.db.prepare('UPDATE installed_cli_registrations SET record_json=? WHERE tool_id=?').run(JSON.stringify({...record,state,enabled:state==='REVIEWED'?record.enabled:false}),toolId);
    });
  }
  updateInstalledCliRegistration(value: InstalledCliRegistration): void {
    const record=InstalledCliRegistrationSchema.parse(value);
    const current=this.installedCliRegistrations().find(r=>r.toolId===record.toolId);
    if(!current||current.state==='REVOKED'||current.manifestFingerprint!==record.manifestFingerprint||current.packageDigest!==record.packageDigest)throw new Error('REGISTRATION_REFUSED');
    const mutable=new Set(['qualification','enabled','executionProfile','qualifiedOperations','dependencyDigest','dependencyFiles','qualificationEvidence']);
    const immutable=(r:InstalledCliRegistration)=>JSON.stringify(Object.fromEntries(Object.entries(r).filter(([key])=>!mutable.has(key))));
    if(immutable(current)!==immutable(record))throw new Error('REGISTRATION_IDENTITY_IMMUTABLE');
    this.db.prepare('UPDATE installed_cli_registrations SET record_json=? WHERE tool_id=?').run(JSON.stringify(record),record.toolId);
  }
  private readonly db: DatabaseSync;
  private open = true;

  constructor(dbPath: string) {
    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA foreign_keys=ON');
    // SW-066: the busy timeout must be in force BEFORE the journal-mode switch. Several processes opening a fresh database at once make that switch take a short
    // exclusive lock; with the timeout set afterwards the losers failed at once with SQLITE_BUSY ("database is locked", seen as an intermittent b02-multiwriter failure).
    this.db.exec('PRAGMA busy_timeout=5000');
    this.db.exec('PRAGMA journal_mode=WAL');
    const row = this.db.prepare('PRAGMA user_version').get() as { user_version: number };
    if (row.user_version > LEDGER_SCHEMA_VERSION) {
      this.db.close();
      this.open = false;
      throw new Error('LEDGER_SCHEMA_TOO_NEW');
    }
    if (row.user_version < LEDGER_SCHEMA_VERSION) {
      // SQLite table-reconstruction sequence. Check all child FKs before commit.
      this.db.exec('PRAGMA foreign_keys=OFF');
      try {
        // One transaction: a failed migration leaves the database at its previous version, unchanged.
        this.immediate(() => {
          const from = (this.db.prepare('PRAGMA user_version').get() as { user_version: number }).user_version;
          if (from < 1) this.db.exec(SCHEMA_V1_SQL);
          if (from < 2) this.db.exec(MIGRATION_V2_SQL);
          if (from < 3) this.db.exec(MIGRATION_V3_SQL);
          if (from < 4) {
            this.db.exec(MIGRATION_V4_SQL);
            const old = this.db.prepare('SELECT run_id, prompt_text, created_at FROM run_intents').all() as Array<{ run_id: string; prompt_text: string; created_at: string }>;
            const ins = this.db.prepare('INSERT INTO prompt_snapshots (run_id, prompt_sha256, prompt_bytes, created_at) VALUES (?, ?, ?, ?)');
            for (const r of old) ins.run(r.run_id, sha256Hex(r.prompt_text), Math.max(1, Buffer.byteLength(r.prompt_text, 'utf8')), r.created_at);
          }
          if (from < 5) this.db.exec(MIGRATION_V5_SQL);
          if (from < 6) this.db.exec(MIGRATION_V6_SQL);
          if (from < 7) this.db.exec(MIGRATION_V7_SQL);
          if (from < 8) this.db.exec(MIGRATION_V8_SQL);
          if (from < 9) this.db.exec(MIGRATION_V9_SQL);
          if (from < 10) this.db.exec(MIGRATION_V10_SQL);
          if (from < 11) this.db.exec(MIGRATION_V11_SQL);
          if (from < 12) this.db.exec(MIGRATION_V12_SQL);
          if (from < 13) this.db.exec(MIGRATION_V13_SQL);
          if (from < 14) this.db.exec(MIGRATION_V14_SQL);
          if (from < 15) this.db.exec(MIGRATION_V15_SQL);
          if (from < 16) this.db.exec(MIGRATION_V16_SQL);
          if (from < 17) this.db.exec(MIGRATION_V17_SQL);
          if (from < 18) this.db.exec(MIGRATION_V18_SQL);
          if (from < 19) this.db.exec(MIGRATION_V19_SQL);
          if (this.db.prepare('PRAGMA foreign_key_check').all().length) throw new Error('LEDGER_FOREIGN_KEY_CHECK');
          this.db.exec(`PRAGMA user_version=${LEDGER_SCHEMA_VERSION}`);
        });
      } catch (err) {
        this.db.close();
        this.open = false;
        throw err;
      }
      this.db.exec('PRAGMA foreign_keys=ON');
    }
  }

  // ---- execution evidence (SW-068) ------------------------------------------------------------------------------------------------------
  /** Proves the evidence store is writable AND readable right now (a committed write, read back, removed). Throws when it is not. */
  telemetryProbe(nowIso: string): void {
    const token = `probe.${nowIso}.${Math.random().toString(36).slice(2, 10)}`;
    this.db.prepare('INSERT INTO execution_telemetry_probe (token, written_at) VALUES (?, ?)').run(token, nowIso);
    const back = this.db.prepare('SELECT token FROM execution_telemetry_probe WHERE token = ?').get(token) as { token: string } | undefined;
    this.db.prepare('DELETE FROM execution_telemetry_probe WHERE token = ?').run(token);
    if (!back || back.token !== token) throw new Error('TELEMETRY_READBACK_FAILED');
  }

  beginExecutionEvidence(h: Omit<ExecutionEvidenceHeader, 'classificationJson' | 'finalizedAt'>, subjectKind: 'TOOL'|'TUNNEL' = 'TOOL'): void {
    this.db.prepare('INSERT INTO execution_evidence (run_id, correlation_id, created_at, driver, output_profile, plugin_id, operation_id, executable_sha256, manifest_fingerprint, config_json, last_stage, subject_kind) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
      .run(h.runId, h.correlationId, h.createdAt, h.driver, h.outputProfile, h.pluginId, h.operationId, h.executableSha256, h.manifestFingerprint, h.configJson, h.lastStage,subjectKind);
  }

  /** One committed row per call (WAL): survives a crash of this process right after it returns. Also advances the last confirmed stage when `stage` is given. */
  appendExecutionEvidence(runId: string, ev: { ts: string; kind: string; stage?: string; data: string; truncated?: boolean }): number {
    const row = this.db.prepare('INSERT INTO execution_evidence_events (run_id, seq, ts, kind, stage, data, truncated) SELECT ?, COALESCE(MAX(seq), 0) + 1, ?, ?, ?, ?, ? FROM execution_evidence_events WHERE run_id = ? RETURNING seq')
      .get(runId, ev.ts, ev.kind, ev.stage ?? null, ev.data, ev.truncated ? 1 : 0, runId) as { seq: number };
    if (ev.stage) this.db.prepare('UPDATE execution_evidence SET last_stage = ? WHERE run_id = ?').run(ev.stage, runId);
    return row.seq;
  }

  finalizeExecutionEvidence(runId: string, classificationJson: string, nowIso: string): void {
    this.db.prepare('UPDATE execution_evidence SET classification_json = ?, finalized_at = ? WHERE run_id = ?').run(classificationJson, nowIso, runId);
  }

  getExecutionEvidence(runId: string): { header: ExecutionEvidenceHeader; events: ExecutionEvidenceEventRow[] } | undefined {
    const h = this.db.prepare('SELECT * FROM execution_evidence WHERE run_id = ?').get(runId) as Record<string, unknown> | undefined;
    if (!h) return undefined;
    const events = (this.db.prepare('SELECT seq, ts, kind, stage, data, truncated FROM execution_evidence_events WHERE run_id = ? ORDER BY seq').all(runId) as Array<Record<string, unknown>>)
      .map((e) => ({ seq: e.seq as number, ts: e.ts as string, kind: e.kind as string, stage: (e.stage as string | null) ?? null, data: e.data as string, truncated: e.truncated === 1 }));
    return {
      header: {
        runId: h.run_id as string, correlationId: h.correlation_id as string, createdAt: h.created_at as string, driver: h.driver as string, outputProfile: (h.output_profile as string | null) ?? null,
        pluginId: h.plugin_id as string, operationId: h.operation_id as string, executableSha256: h.executable_sha256 as string, manifestFingerprint: h.manifest_fingerprint as string,
        configJson: h.config_json as string, lastStage: h.last_stage as string, classificationJson: (h.classification_json as string | null) ?? null, finalizedAt: (h.finalized_at as string | null) ?? null,
      },
      events,
    };
  }

  /** The run id whose evidence carries this correlation id, or (no argument) the most recently started execution. */
  findExecutionEvidenceRun(correlationId?: string): string | undefined {
    const r = (correlationId
      ? this.db.prepare('SELECT run_id FROM execution_evidence WHERE correlation_id = ?').get(correlationId)
      : this.db.prepare('SELECT run_id FROM execution_evidence ORDER BY created_at DESC, rowid DESC LIMIT 1').get()) as { run_id: string } | undefined;
    return r?.run_id;
  }

  /** Retention: deletes evidence (events first) created before the cut-off. Returns the number of executions removed. */
  purgeExecutionEvidence(beforeIso: string): number {
    return this.immediate(() => {
      this.db.prepare('DELETE FROM execution_evidence_events WHERE run_id IN (SELECT run_id FROM execution_evidence WHERE created_at < ?)').run(beforeIso);
      return Number(this.db.prepare('DELETE FROM execution_evidence WHERE created_at < ?').run(beforeIso).changes);
    });
  }

  close(): void {
    if (this.open) {
      this.db.close();
      this.open = false;
    }
  }

  private immediate<T>(fn: () => T): T {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const out = fn();
      this.db.exec('COMMIT');
      return out;
    } catch (err) {
      try { this.db.exec('ROLLBACK'); } catch { /* already rolled back */ }
      throw err;
    }
  }

  // ---- projects -----------------------------------------------------------
  insertProject(projectId: string, canonicalRoot: string, createdAt: string): void {
    this.db
      .prepare('INSERT INTO projects (project_id, canonical_root, created_at) VALUES (?, ?, ?)')
      .run(projectId, canonicalRoot, createdAt);
  }

  getProjectRoot(projectId: string): string | undefined {
    const r = this.db.prepare('SELECT canonical_root FROM projects WHERE project_id = ?').get(projectId) as
      | { canonical_root: string } | undefined;
    return r?.canonical_root;
  }

  // ---- pairing ------------------------------------------------------------
  insertChallenge(challengeId: string, origin: string, codeSha256: string, expiresAtIso: string): void {
    this.db
      .prepare('INSERT INTO pairing_challenges (challenge_id, exact_origin, code_sha256, expires_at) VALUES (?, ?, ?, ?)')
      .run(challengeId, origin, codeSha256, expiresAtIso);
  }

  /**
   * Atomic single-use redemption. A wrong code persists its failed-attempt increment; an origin
   * mismatch is denied without counting (so a foreign origin cannot lock out the real extension).
   */
  redeemPairing(input: {
    challengeId: string;
    origin: string;
    codeSha256: string;
    nowMs: number;
    principalId: string;
    tokenSha256: string;
    tokenExpiresAtIso: string;
  }): RedeemResult {
    return this.immediate<RedeemResult>(() => {
      const ch = this.db
        .prepare('SELECT exact_origin, code_sha256, expires_at, failed_attempts, consumed_at FROM pairing_challenges WHERE challenge_id = ?')
        .get(input.challengeId) as
        | { exact_origin: string; code_sha256: string; expires_at: string; failed_attempts: number; consumed_at: string | null }
        | undefined;
      if (!ch) return 'INVALID';
      if (ch.exact_origin !== input.origin) return 'ORIGIN';
      if (ch.consumed_at !== null) return 'USED';
      if (Date.parse(ch.expires_at) <= input.nowMs) return 'EXPIRED';
      if (ch.failed_attempts >= MAX_PAIRING_FAILED_ATTEMPTS) return 'LOCKED';
      if (!digestEquals(ch.code_sha256, input.codeSha256)) {
        this.db
          .prepare('UPDATE pairing_challenges SET failed_attempts = failed_attempts + 1 WHERE challenge_id = ?')
          .run(input.challengeId);
        return 'INVALID';
      }
      this.db
        .prepare('UPDATE pairing_challenges SET consumed_at = ? WHERE challenge_id = ?')
        .run(new Date(input.nowMs).toISOString(), input.challengeId);
      this.db
        .prepare('INSERT INTO principals (principal_id, exact_origin, token_sha256, token_expires_at, enabled) VALUES (?, ?, ?, ?, 1)')
        .run(input.principalId, ch.exact_origin, input.tokenSha256, input.tokenExpiresAtIso);
      return 'OK';
    });
  }

  findPrincipalByTokenSha256(tokenSha256: string): PrincipalRow | undefined {
    const r = this.db
      .prepare("SELECT principal_id, exact_origin, token_sha256, token_expires_at, enabled FROM principals WHERE token_sha256 = ? AND kind='chrome'")
      .get(tokenSha256) as
      | { principal_id: string; exact_origin: string; token_sha256: string; token_expires_at: string; enabled: number }
      | undefined;
    if (!r || !digestEquals(r.token_sha256, tokenSha256)) return undefined;
    return {
      principalId: r.principal_id,
      exactOrigin: r.exact_origin,
      tokenExpiresAt: r.token_expires_at,
      enabled: r.enabled === 1,
    };
  }

  /** True if the origin belongs to a stored principal or an unconsumed challenge (used for CORS echo only). */
  isKnownOrigin(origin: string): boolean {
    const a = this.db.prepare('SELECT 1 AS x FROM principals WHERE exact_origin = ? LIMIT 1').get(origin);
    if (a) return true;
    const b = this.db
      .prepare('SELECT 1 AS x FROM pairing_challenges WHERE exact_origin = ? AND consumed_at IS NULL LIMIT 1')
      .get(origin);
    return Boolean(b);
  }

  // ---- grants -------------------------------------------------------------
  remotePrincipal(issuer: string, subject: string, epoch: number): { principalId: string; epoch: number; enabled: boolean } {
    const principalId = `remote.${sha256Hex(JSON.stringify([issuer, subject]))}`;
    this.db.prepare("INSERT INTO principals(principal_id,enabled,kind,issuer,subject,epoch) VALUES(?,1,'remote',?,?,?) ON CONFLICT(issuer,subject) DO NOTHING").run(principalId, issuer, subject, epoch);
    return this.getRemotePrincipal(principalId)!;
  }

  getRemotePrincipal(principalId: string): { principalId: string; epoch: number; enabled: boolean } | undefined {
    const r = this.db.prepare("SELECT principal_id,epoch,enabled FROM principals WHERE principal_id=? AND kind='remote'").get(principalId) as { principal_id: string; epoch: number; enabled: number } | undefined;
    return r ? { principalId: r.principal_id, epoch: r.epoch, enabled: r.enabled === 1 } : undefined;
  }

  /** Trusted-local bounded inventory; the caller must enforce installed-tool ownership. */
  pendingInstalledCliRuns(projectId:string,pluginId:string):RunDetail[]{
    const rows=this.db.prepare("SELECT run_id,principal_id FROM run_intents WHERE project_id=? AND plugin_id=? AND lifecycle_state='AWAITING_USER_APPROVAL' ORDER BY created_at DESC LIMIT 51").all(projectId,pluginId) as Array<{run_id:string;principal_id:string}>;
    if(rows.length>50)throw new Error('PENDING_RUN_BOUND');
    return rows.map(r=>this.getRunDetailForPrincipal(r.principal_id,r.run_id)!);
  }

  /** Bounded trusted-local enrollment inventory. Never exposes subjects, tokens or Chrome identities. */
  remotePrincipalsForIssuer(issuer: string): Array<{principalId: string; epoch: number; enabled: boolean}> {
    const rows=this.db.prepare("SELECT principal_id,epoch,enabled FROM principals WHERE kind='remote' AND issuer=? ORDER BY principal_id LIMIT 51").all(issuer) as Array<{principal_id:string;epoch:number;enabled:number}>;
    if(rows.length>50)throw new Error('REMOTE_PRINCIPAL_INVENTORY_BOUND');
    return rows.map(r=>({principalId:r.principal_id,epoch:r.epoch,enabled:r.enabled===1}));
  }

  /** Trusted local revocation; old credential epochs and grants never revive. */
  revokeRemoteEpoch(principalId: string): void {
    this.db.prepare("UPDATE principals SET epoch=epoch+1 WHERE principal_id=? AND kind='remote'").run(principalId);
  }

  insertRemoteDisclosureGrant(g: { grantId: string; principalId: string; projectId: string; pluginId: string; scope: 'catalog' | 'read_documentation'; epoch: number; expiresAt: string }): void {
    this.db.prepare("INSERT INTO grants(grant_id,principal_id,project_id,plugin_id,operation_id,max_effect_class,expires_at,requires_confirmation,consent_mode,disclosure_scope,remote_epoch) VALUES(?,?,?,?,?,'read',?,1,'LOCAL_CONFIRM',?,?)").run(g.grantId,g.principalId,g.projectId,g.pluginId,`gateway.${g.scope}`,g.expiresAt,g.scope,g.epoch);
  }

  remoteDisclosureGrants(principalId: string, pluginId: string, scope: 'catalog' | 'read_documentation', epoch: number, nowIso: string, projectId?: string): Array<{ grantId: string; projectId: string; expiresAt: string }> {
    const rows = this.db.prepare("SELECT grant_id,project_id,expires_at FROM grants WHERE principal_id=? AND plugin_id=? AND operation_id=? AND disclosure_scope=? AND remote_epoch=? AND max_effect_class='read' AND expires_at>? AND (? IS NULL OR project_id=?) ORDER BY grant_id LIMIT 256").all(principalId,pluginId,`gateway.${scope}`,scope,epoch,nowIso,projectId ?? null,projectId ?? null) as Array<{ grant_id: string; project_id: string; expires_at: string }>;
    return rows.map(r => ({ grantId: r.grant_id, projectId: r.project_id, expiresAt: r.expires_at }));
  }

  appendGatewayAudit(principalId: string, operation: string, decision: 'ALLOW' | 'DENY', contentSha256: string, occurredAt: string): void {
    this.db.prepare('INSERT INTO gateway_audit(principal_id,operation,decision,content_sha256,occurred_at) VALUES(?,?,?,?,?)').run(principalId,operation,decision,contentSha256,occurredAt);
  }

  insertGrant(g: {
    grantId: string; principalId: string; projectId: string; pluginId: string; operationId: string;
    maxEffectClass: string; expiresAtIso: string; requiresConfirmation: boolean; consentMode?: ConsentModeName; trustedScopeJson?: string; remoteEpoch?: number;
  }): void {
    this.db
      .prepare('INSERT INTO grants (grant_id, principal_id, project_id, plugin_id, operation_id, max_effect_class, expires_at, requires_confirmation, consent_mode, trusted_scope_json, remote_epoch) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
      .run(g.grantId, g.principalId, g.projectId, g.pluginId, g.operationId, g.maxEffectClass, g.expiresAtIso, g.requiresConfirmation ? 1 : 0, g.consentMode ?? 'LOCAL_CONFIRM',g.trustedScopeJson??null,g.remoteEpoch??null);
  }
  getTrustedGrantScope(grantId:string): {scopeJson:string;epoch:number}|undefined {
    const r=this.db.prepare('SELECT trusted_scope_json,remote_epoch FROM grants WHERE grant_id=? AND trusted_scope_json IS NOT NULL AND disclosure_scope IS NULL').get(grantId) as {trusted_scope_json:string;remote_epoch:number}|undefined;
    return r?{scopeJson:r.trusted_scope_json,epoch:r.remote_epoch}:undefined;
  }

  /** Trusted-local revocation: deletes one stored grant. Returns true if a grant was removed. */
  revokeGrant(grantId: string): boolean {
    return Number(this.db.prepare('DELETE FROM grants WHERE grant_id = ?').run(grantId).changes) > 0;
  }

  /** Trusted-local revocation: disables a principal so its bearer no longer authorizes anything. */
  disablePrincipal(principalId: string): boolean {
    return Number(this.db.prepare('UPDATE principals SET enabled = 0 WHERE principal_id = ?').run(principalId).changes) > 0;
  }

  principalExists(principalId: string): boolean {
    return Boolean(this.db.prepare('SELECT 1 AS x FROM principals WHERE principal_id = ?').get(principalId));
  }

  findGrants(principalId: string, projectId: string, pluginId: string, operationId: string): GrantRow[] {
    const rows = this.db
      .prepare('SELECT grant_id, max_effect_class, expires_at, requires_confirmation, consent_mode FROM grants WHERE principal_id = ? AND project_id = ? AND plugin_id = ? AND operation_id = ?')
      .all(principalId, projectId, pluginId, operationId) as Array<{
        grant_id: string; max_effect_class: string; expires_at: string; requires_confirmation: number; consent_mode: ConsentModeName;
      }>;
    return rows.map((r) => ({
      grantId: r.grant_id,
      maxEffectClass: r.max_effect_class,
      expiresAt: r.expires_at,
      requiresConfirmation: r.requires_confirmation === 1,
      consentMode: r.consent_mode,
    }));
  }

  /** Unexpired grants of one principal (for the workflow's operation list; C03 still decides admission). */
  listActiveGrants(principalId: string, nowIso: string): ActiveGrantRow[] {
    const rows = this.db
      .prepare('SELECT grant_id, project_id, plugin_id, operation_id, max_effect_class, expires_at, consent_mode FROM grants WHERE principal_id = ? AND expires_at > ? ORDER BY project_id, plugin_id, operation_id, expires_at DESC LIMIT 64')
      .all(principalId, nowIso) as Array<{ grant_id: string; project_id: string; plugin_id: string; operation_id: string; max_effect_class: string; expires_at: string; consent_mode: ConsentModeName }>;
    return rows.map((r) => ({ grantId: r.grant_id, projectId: r.project_id, pluginId: r.plugin_id, operationId: r.operation_id, maxEffectClass: r.max_effect_class, expiresAt: r.expires_at, consentMode: r.consent_mode }));
  }

  // ---- installations (SW-062) ---------------------------------------------

  /** Creates the installation and its stable principal in ONE transaction. The principal's initial token digest is random and already expired (unusable). */
  createInstallation(i: { installationId: string; principalId: string; extensionOrigin: string; secretSha256: string; placeholderTokenSha256: string; nowIso: string }): void {
    this.immediate(() => {
      this.db.prepare('INSERT INTO principals (principal_id, exact_origin, token_sha256, token_expires_at, enabled) VALUES (?, ?, ?, ?, 1)').run(i.principalId, i.extensionOrigin, i.placeholderTokenSha256, i.nowIso);
      this.db.prepare('INSERT INTO installations (installation_id, principal_id, extension_origin, secret_sha256, created_at) VALUES (?, ?, ?, ?, ?)').run(i.installationId, i.principalId, i.extensionOrigin, i.secretSha256, i.nowIso);
    });
  }

  getInstallation(installationId: string): InstallationRow | undefined {
    const r = this.db.prepare('SELECT * FROM installations WHERE installation_id = ?').get(installationId) as Record<string, unknown> | undefined;
    return r && this.toInstallation(r);
  }

  listInstallations(): InstallationRow[] {
    return (this.db.prepare('SELECT * FROM installations ORDER BY created_at').all() as Array<Record<string, unknown>>).map((r) => this.toInstallation(r));
  }

  private toInstallation(r: Record<string, unknown>): InstallationRow {
    return {
      installationId: String(r.installation_id), principalId: String(r.principal_id), extensionOrigin: String(r.extension_origin), secretSha256: String(r.secret_sha256),
      failedAttempts: Number(r.failed_attempts), sessionsIssued: Number(r.sessions_issued), createdAt: String(r.created_at), revokedAt: (r.revoked_at as string | null) ?? null,
    };
  }

  /**
   * Atomic session issue: the installation must be unrevoked, not locked, bound to exactly this origin and present the right secret; then the principal's
   * bearer digest is ROTATED (the previous bearer stops working at once). A wrong secret persists one failed attempt.
   */
  issueInstallationSession(input: { installationId: string; origin: string; secretSha256: string; tokenSha256: string; tokenExpiresAtIso: string; maxFailedAttempts: number }):
    { kind: 'OK'; principalId: string } | { kind: 'REFUSED'; reason: 'UNKNOWN' | 'REVOKED' | 'ORIGIN' | 'LOCKED' | 'SECRET' | 'PRINCIPAL_DISABLED' } {
    return this.immediate(() => {
      const inst = this.getInstallation(input.installationId);
      if (!inst) return { kind: 'REFUSED' as const, reason: 'UNKNOWN' as const };
      if (inst.revokedAt !== null) return { kind: 'REFUSED' as const, reason: 'REVOKED' as const };
      if (inst.extensionOrigin !== input.origin) return { kind: 'REFUSED' as const, reason: 'ORIGIN' as const };
      if (inst.failedAttempts >= input.maxFailedAttempts) return { kind: 'REFUSED' as const, reason: 'LOCKED' as const };
      if (!digestEquals(inst.secretSha256, input.secretSha256)) {
        this.db.prepare('UPDATE installations SET failed_attempts = failed_attempts + 1 WHERE installation_id = ?').run(input.installationId);
        return { kind: 'REFUSED' as const, reason: 'SECRET' as const };
      }
      if (!this.principalIsEnabled(inst.principalId)) return { kind: 'REFUSED' as const, reason: 'PRINCIPAL_DISABLED' as const };
      this.db.prepare('UPDATE principals SET token_sha256 = ?, token_expires_at = ? WHERE principal_id = ?').run(input.tokenSha256, input.tokenExpiresAtIso, inst.principalId);
      this.db.prepare('UPDATE installations SET sessions_issued = sessions_issued + 1, failed_attempts = 0 WHERE installation_id = ?').run(input.installationId);
      return { kind: 'OK' as const, principalId: inst.principalId };
    });
  }

  recordInstallationFailure(installationId: string): void {
    this.db.prepare('UPDATE installations SET failed_attempts = failed_attempts + 1 WHERE installation_id = ?').run(installationId);
  }

  /** Revocation is one-way: the installation is marked revoked and its principal disabled (every bearer and grant stops authorizing at once). */
  revokeInstallation(installationId: string, nowIso: string): boolean {
    return this.immediate(() => {
      const inst = this.getInstallation(installationId);
      if (!inst || inst.revokedAt !== null) return false;
      this.db.prepare('UPDATE installations SET revoked_at = ? WHERE installation_id = ?').run(nowIso, installationId);
      this.db.prepare('UPDATE principals SET enabled = 0 WHERE principal_id = ?').run(inst.principalId);
      return true;
    });
  }

  // ---- durable captures (SW-062) ------------------------------------------

  /** Idempotent: the id is derived from principal + content + document identity, so a repeated gesture on the same selection returns the same capture. */
  storeCapture(c: { captureId: string; principalId: string; sha256: string; bytes: number; sealed: Uint8Array; createdAt: string; expiresAt: string }): { row: CaptureRow; duplicate: boolean } {
    return this.immediate(() => {
      const existing = this.getCaptureRow(c.captureId);
      if (existing) {
        if (existing.principalId !== c.principalId || existing.sha256 !== c.sha256) throw new Error('CAPTURE_ID_COLLISION');
        if (existing.dismissedAt === null) return { row: existing, duplicate: true };
        // the user dismissed it and captured the same selection again: it becomes current again only if it was never used for a run
        if (existing.consumedRunId === null) {
          this.db.prepare('DELETE FROM capture_snapshots WHERE capture_id = ?').run(c.captureId);
        } else {
          return { row: existing, duplicate: true };
        }
      }
      this.db.prepare('INSERT INTO capture_snapshots (capture_id, principal_id, text_sha256, text_bytes, sealed, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
        .run(c.captureId, c.principalId, c.sha256, c.bytes, c.sealed, c.createdAt, c.expiresAt);
      return { row: this.getCaptureRow(c.captureId) as CaptureRow, duplicate: false };
    });
  }

  private getCaptureRow(captureId: string): CaptureRow | undefined {
    const r = this.db.prepare('SELECT * FROM capture_snapshots WHERE capture_id = ?').get(captureId) as Record<string, unknown> | undefined;
    return r && {
      captureId: String(r.capture_id), principalId: String(r.principal_id), sha256: String(r.text_sha256), bytes: Number(r.text_bytes), sealed: r.sealed as Uint8Array,
      createdAt: String(r.created_at), expiresAt: String(r.expires_at), consumedRunId: (r.consumed_run_id as string | null) ?? null,
      consentMode: (r.consent_mode as ConsentModeName | null) ?? null, dismissedAt: (r.dismissed_at as string | null) ?? null,
    };
  }

  getCapture(principalId: string, captureId: string): CaptureRow | undefined {
    const r = this.getCaptureRow(captureId);
    return r && r.principalId === principalId ? r : undefined;
  }

  /** The newest capture of this principal that the user did not dismiss (expired ones are reported as expired by the caller). */
  latestCapture(principalId: string): CaptureRow | undefined {
    const r = this.db.prepare('SELECT capture_id FROM capture_snapshots WHERE principal_id = ? AND dismissed_at IS NULL ORDER BY created_at DESC, rowid DESC LIMIT 1').get(principalId) as { capture_id: string } | undefined;
    return r ? this.getCaptureRow(r.capture_id) : undefined;
  }

  dismissCapture(principalId: string, captureId: string, nowIso: string): boolean {
    return Number(this.db.prepare('UPDATE capture_snapshots SET dismissed_at = ? WHERE capture_id = ? AND principal_id = ? AND dismissed_at IS NULL').run(nowIso, captureId, principalId).changes) === 1;
  }

  /** Binds a capture to its ONE run (first writer wins). Returns the bound run id (which may be an earlier run on a duplicate request). */
  bindCaptureRun(principalId: string, captureId: string, runId: string, consent: ConsentModeName): string | undefined {
    return this.immediate(() => {
      const c = this.getCapture(principalId, captureId);
      if (!c) return undefined;
      if (c.consumedRunId !== null) return c.consumedRunId;
      this.db.prepare('UPDATE capture_snapshots SET consumed_run_id = ?, consent_mode = ? WHERE capture_id = ? AND consumed_run_id IS NULL').run(runId, consent, captureId);
      return runId;
    });
  }

  /** Expired captures that never fed a run are deleted with their ciphertext. Consumed captures stay as the run's origin binding. */
  purgeExpiredCaptures(nowIso: string): number {
    return Number(this.db.prepare('DELETE FROM capture_snapshots WHERE consumed_run_id IS NULL AND expires_at <= ?').run(nowIso).changes);
  }

  // ---- return state machine (SW-062) ---------------------------------------

  getReturnSnapshot(principalId: string, runId: string): ReturnSnapshotRow | undefined {
    const row = this.db.prepare('SELECT return_id, run_id, project_id, text_sha256, text_bytes, text_content, created_at FROM return_snapshots WHERE run_id = ? AND principal_id = ?').get(runId, principalId) as
      | { return_id: string; run_id: string; project_id: string; text_sha256: string; text_bytes: number; text_content: string; created_at: string } | undefined;
    if (!row) return undefined;
    const s: ReturnSnapshotRow = { returnId: row.return_id, runId: row.run_id, projectId: row.project_id, text: row.text_content, sha256: row.text_sha256, bytes: row.text_bytes, createdAt: row.created_at };
    return sha256Hex(s.text) === s.sha256 && Buffer.byteLength(s.text, 'utf8') === s.bytes ? s : undefined;
  }

  getReturnSnapshotById(principalId: string, returnId: string): ReturnSnapshotRow | undefined {
    const r = this.db.prepare('SELECT run_id FROM return_snapshots WHERE return_id = ? AND principal_id = ?').get(returnId, principalId) as { run_id: string } | undefined;
    return r ? this.getReturnSnapshot(principalId, r.run_id) : undefined;
  }

  getCaptureByRun(principalId: string, runId: string): CaptureRow | undefined {
    const r = this.db.prepare('SELECT capture_id FROM capture_snapshots WHERE consumed_run_id = ? AND principal_id = ?').get(runId, principalId) as { capture_id: string } | undefined;
    return r ? this.getCaptureRow(r.capture_id) : undefined;
  }

  appendReturnTarget(returnId: string, reason: 'ORIGIN' | 'USER_REBIND', sealed: Uint8Array, nowIso: string): number {
    return this.immediate(() => {
      const n = (this.db.prepare('SELECT COALESCE(MAX(sequence_no), 0) + 1 AS n FROM return_targets WHERE return_id = ?').get(returnId) as { n: number }).n;
      this.db.prepare('INSERT INTO return_targets (return_id, sequence_no, reason, sealed, created_at) VALUES (?, ?, ?, ?, ?)').run(returnId, n, reason, sealed, nowIso);
      return n;
    });
  }

  latestReturnTarget(returnId: string): { sequenceNo: number; reason: string; sealed: Uint8Array } | undefined {
    const r = this.db.prepare('SELECT sequence_no, reason, sealed FROM return_targets WHERE return_id = ? ORDER BY sequence_no DESC LIMIT 1').get(returnId) as { sequence_no: number; reason: string; sealed: Uint8Array } | undefined;
    return r && { sequenceNo: r.sequence_no, reason: r.reason, sealed: r.sealed };
  }

  latestReturnReceipt(returnId: string): { state: ReturnStateName; code: string | null; sequenceNo: number } | undefined {
    const r = this.db.prepare('SELECT sequence_no, state, code FROM return_receipts WHERE return_id = ? ORDER BY sequence_no DESC LIMIT 1').get(returnId) as { sequence_no: number; state: ReturnStateName; code: string | null } | undefined;
    return r && { state: r.state, code: r.code, sequenceNo: r.sequence_no };
  }

  /** Appends one receipt if `allowed(current)` says the transition is legal; all inside one transaction. */
  appendReturnReceipt(returnId: string, next: ReturnStateName, code: string | null, editor: string | null, nowIso: string, allowed: (current: ReturnStateName) => boolean): { kind: 'OK'; state: ReturnStateName } | { kind: 'REJECTED'; current: ReturnStateName } {
    return this.immediate(() => {
      const cur = this.latestReturnReceipt(returnId)?.state ?? 'RETURN_READY';
      if (!allowed(cur)) return { kind: 'REJECTED' as const, current: cur };
      const n = (this.db.prepare('SELECT COALESCE(MAX(sequence_no), 0) + 1 AS n FROM return_receipts WHERE return_id = ?').get(returnId) as { n: number }).n;
      this.db.prepare('INSERT INTO return_receipts (return_id, sequence_no, state, code, editor, created_at) VALUES (?, ?, ?, ?, ?, ?)').run(returnId, n, next, code, editor, nowIso);
      return { kind: 'OK' as const, state: next };
    });
  }

  countReturnTargets(returnId: string): number {
    return (this.db.prepare('SELECT COUNT(*) AS n FROM return_targets WHERE return_id = ?').get(returnId) as { n: number }).n;
  }

  // ---- workflow preferences (SW-062) --------------------------------------
  /** Local principal's durable activity; never accepts a caller-supplied principal or SQL cursor. */
  commandCenterRuns(principalId:string):RunDetail[]{
    const rows=this.db.prepare(`SELECT r.run_id,r.principal_id FROM run_intents r WHERE EXISTS(
      SELECT 1 FROM installed_cli_registrations c WHERE json_extract(c.record_json,'$.ownerPrincipalId')=?
      AND json_extract(c.record_json,'$.toolId')=r.plugin_id AND json_extract(c.record_json,'$.projectId')=r.project_id)
      ORDER BY r.created_at DESC,r.run_id DESC LIMIT 50`).all(principalId) as {run_id:string;principal_id:string}[];
    return rows.map(r=>this.getRunDetailForPrincipal(r.principal_id,r.run_id)!);
  }
  commandCenterProjects(principalId:string,nowIso:string):string[]{
    const ids=new Set(this.listActiveGrants(principalId,nowIso).map(g=>g.projectId));
    for(const r of this.installedCliRegistrations())if(r.ownerPrincipalId===principalId&&r.state!=='REVOKED')ids.add(r.projectId);
    return [...ids].sort().slice(0,64);
  }
  setCommandCenterProject(principalId:string,projectId:string):void {
    this.db.prepare('INSERT INTO command_center_preferences(principal_id,project_id) VALUES(?,?) ON CONFLICT(principal_id) DO UPDATE SET project_id=excluded.project_id').run(principalId,projectId);
  }
  getCommandCenterProject(principalId:string):string|undefined {
    return (this.db.prepare('SELECT project_id FROM command_center_preferences WHERE principal_id=?').get(principalId) as {project_id:string}|undefined)?.project_id;
  }

  setPreference(principalId: string, p: { projectId: string; pluginId: string; operationId: string }, nowIso: string): void {
    this.db.prepare('INSERT INTO workflow_preferences (principal_id, project_id, plugin_id, operation_id, updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(principal_id) DO UPDATE SET project_id = excluded.project_id, plugin_id = excluded.plugin_id, operation_id = excluded.operation_id, updated_at = excluded.updated_at')
      .run(principalId, p.projectId, p.pluginId, p.operationId, nowIso);
  }

  getPreference(principalId: string): { projectId: string; pluginId: string; operationId: string } | undefined {
    const r = this.db.prepare('SELECT project_id, plugin_id, operation_id FROM workflow_preferences WHERE principal_id = ?').get(principalId) as { project_id: string; plugin_id: string; operation_id: string } | undefined;
    return r && { projectId: r.project_id, pluginId: r.plugin_id, operationId: r.operation_id };
  }

  // ---- run intents --------------------------------------------------------
  reserveIntent(input: ReserveIntentInput): ReserveIntentResult {
    return this.immediate<ReserveIntentResult>(() => {
      const byKey = this.selectRunBy('idempotency_key', input.principalId, input.idempotencyKey);
      const byReq = this.selectRunBy('request_id', input.principalId, input.requestId);
      if (byKey || byReq) {
        if (
          byKey && byReq && byKey.run.runId === byReq.run.runId &&
          byKey.fingerprint === input.fingerprint
        ) {
          return { kind: 'DUPLICATE', run: byKey.run };
        }
        return { kind: 'CONFLICT' };
      }
      const last = input.states[input.states.length - 1];
      this.db
        .prepare('INSERT INTO run_intents (run_id, principal_id, request_id, idempotency_key, request_fingerprint, project_id, plugin_id, operation_id, prompt_text, lifecycle_state, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
        .run(input.runId, input.principalId, input.requestId, input.idempotencyKey, input.fingerprint,
          input.projectId, input.pluginId, input.operationId, input.promptText, last.state, input.nowIso, input.nowIso);
      const ev = this.db.prepare('INSERT INTO run_events (run_id, sequence_no, state, occurred_at, reason) VALUES (?, ?, ?, ?, ?)');
      input.states.forEach((s, i) => ev.run(input.runId, i + 1, s.state, input.nowIso, s.reason));
      this.db
        .prepare('INSERT INTO prompt_snapshots (run_id, prompt_sha256, prompt_bytes, created_at) VALUES (?, ?, ?, ?)')
        .run(input.runId, sha256Hex(input.promptText), Math.max(1, Buffer.byteLength(input.promptText, 'utf8')), input.nowIso);
      return {
        kind: 'CREATED',
        run: {
          runId: input.runId, principalId: input.principalId, lifecycleState: last.state,
          createdAt: input.nowIso, updatedAt: input.nowIso,
        },
      };
    });
  }

  private selectRunBy(column: 'idempotency_key' | 'request_id', principalId: string, value: string):
    { run: RunRow; fingerprint: string } | undefined {
    const sql = `SELECT run_id, principal_id, request_fingerprint, lifecycle_state, created_at, updated_at FROM run_intents WHERE principal_id = ? AND ${column} = ?`;
    const r = this.db.prepare(sql).get(principalId, value) as
      | { run_id: string; principal_id: string; request_fingerprint: string; lifecycle_state: LifecycleStateName; created_at: string; updated_at: string }
      | undefined;
    if (!r) return undefined;
    return {
      fingerprint: r.request_fingerprint,
      run: { runId: r.run_id, principalId: r.principal_id, lifecycleState: r.lifecycle_state, createdAt: r.created_at, updatedAt: r.updated_at },
    };
  }

  getRunForPrincipal(principalId: string, runId: string): RunRow | undefined {
    const r = this.db
      .prepare('SELECT run_id, principal_id, lifecycle_state, created_at, updated_at FROM run_intents WHERE run_id = ? AND principal_id = ?')
      .get(runId, principalId) as
      | { run_id: string; principal_id: string; lifecycle_state: LifecycleStateName; created_at: string; updated_at: string }
      | undefined;
    return r
      ? { runId: r.run_id, principalId: r.principal_id, lifecycleState: r.lifecycle_state, createdAt: r.created_at, updatedAt: r.updated_at }
      : undefined;
  }

  /**
   * Restart reconciliation: runs recorded as possibly executing become UNKNOWN exactly once.
   * The caller supplies the shared lifecycle validator, which is invoked for every row; if it throws,
   * the whole reconciliation rolls back. Never produces QUEUED/COMPLETED/FAILED and never launches anything.
   */
  recoverUncertainRuns(
    uncertainStates: readonly LifecycleStateName[],
    validateTransition: (from: LifecycleStateName, to: LifecycleStateName) => void,
    reason: string,
    nowIso: string
  ): number {
    return this.immediate<number>(() => {
      const placeholders = uncertainStates.map(() => '?').join(',');
      const rows = this.db
        .prepare(`SELECT run_id, lifecycle_state FROM run_intents WHERE lifecycle_state IN (${placeholders}) ORDER BY run_id`)
        .all(...uncertainStates) as Array<{ run_id: string; lifecycle_state: LifecycleStateName }>;
      for (const r of rows) {
        validateTransition(r.lifecycle_state, 'UNKNOWN');
        this.appendState(r.run_id, 'UNKNOWN', reason, nowIso);
      }
      return rows.length;
    });
  }

  /** Appends one gap-free ordered event and updates the run state. Must run inside a transaction. */
  private appendState(runId: string, state: LifecycleStateName, reason: string, nowIso: string): void {
    const seq = this.db.prepare('SELECT COALESCE(MAX(sequence_no), 0) + 1 AS n FROM run_events WHERE run_id = ?').get(runId) as { n: number };
    this.db.prepare('UPDATE run_intents SET lifecycle_state = ?, updated_at = ? WHERE run_id = ?').run(state, nowIso, runId);
    this.db.prepare('INSERT INTO run_events (run_id, sequence_no, state, occurred_at, reason) VALUES (?, ?, ?, ?, ?)').run(runId, seq.n, state, nowIso, reason);
  }

  // ---- approval challenges ------------------------------------------------
  insertApprovalChallenge(a: {
    approvalId: string; runId: string; principalId: string; codeSha256: string;
    fingerprint: string; expiresAtIso: string; createdAtIso: string;
  }): void {
    this.db
      .prepare('INSERT INTO approval_challenges (approval_id, run_id, principal_id, code_sha256, request_fingerprint, expires_at, consumed_at, created_at) VALUES (?, ?, ?, ?, ?, ?, NULL, ?)')
      .run(a.approvalId, a.runId, a.principalId, a.codeSha256, a.fingerprint, a.expiresAtIso, a.createdAtIso);
  }

  principalIsEnabled(principalId: string): boolean {
    const r = this.db.prepare("SELECT enabled FROM principals WHERE principal_id = ? AND kind='chrome'").get(principalId) as { enabled: number } | undefined;
    return r?.enabled === 1;
  }

  /**
   * Trusted-local lookup of the owning principal of one exact run id, for the attended operator console only.
   * Not exposed over HTTP; there is no listing or search.
   */
  getRunOwnerPrincipalId(runId: string): string | undefined {
    const r = this.db.prepare('SELECT principal_id FROM run_intents WHERE run_id = ?').get(runId) as { principal_id: string } | undefined;
    return r?.principal_id;
  }

  getRunDetailForPrincipal(principalId: string, runId: string): RunDetail | undefined {
    const r = this.db
      .prepare('SELECT run_id, principal_id, lifecycle_state, created_at, updated_at, request_fingerprint, project_id, plugin_id, operation_id FROM run_intents WHERE run_id = ? AND principal_id = ?')
      .get(runId, principalId) as
      | { run_id: string; principal_id: string; lifecycle_state: LifecycleStateName; created_at: string; updated_at: string; request_fingerprint: string; project_id: string; plugin_id: string; operation_id: string }
      | undefined;
    return r && {
      runId: r.run_id, principalId: r.principal_id, lifecycleState: r.lifecycle_state,
      createdAt: r.created_at, updatedAt: r.updated_at, fingerprint: r.request_fingerprint,
      projectId: r.project_id, pluginId: r.plugin_id, operationId: r.operation_id,
    };
  }

  /**
   * Single atomic decision point (BEGIN IMMEDIATE). `decide` runs inside the transaction on the
   * committed row and returns a plan; policy lives in C03/C05, storage and ordering live here.
   * If `decide` throws, or any write fails (including consuming the approval), everything rolls back.
   */
  applyDecision(
    principalId: string,
    runId: string,
    approvalId: string | undefined,
    nowIso: string,
    decide: (run: RunDetail, approval: ApprovalRow | undefined) => DecisionPlan
  ): DecisionResult {
    return this.immediate<DecisionResult>(() => {
      const run = this.getRunDetailForPrincipal(principalId, runId);
      if (!run) return { kind: 'NOT_FOUND' };
      let approval: ApprovalRow | undefined;
      if (approvalId !== undefined) {
        const a = this.db
          .prepare('SELECT approval_id, run_id, principal_id, code_sha256, request_fingerprint, expires_at, consumed_at FROM approval_challenges WHERE approval_id = ?')
          .get(approvalId) as
          | { approval_id: string; run_id: string; principal_id: string; code_sha256: string; request_fingerprint: string; expires_at: string; consumed_at: string | null }
          | undefined;
        if (a) {
          approval = {
            approvalId: a.approval_id, runId: a.run_id, principalId: a.principal_id, codeSha256: a.code_sha256,
            fingerprint: a.request_fingerprint, expiresAt: a.expires_at, consumedAt: a.consumed_at,
          };
        }
      }
      const plan = decide(run, approval);
      if (plan.kind === 'REJECT') return { kind: 'REJECTED', code: plan.code };
      if (plan.kind === 'REPLAY') return { kind: 'REPLAY', run };
      if (plan.consumeApproval) {
        if (!approval) throw new Error('APPROVAL_REQUIRED_FOR_CONSUME');
        const res = this.db
          .prepare('UPDATE approval_challenges SET consumed_at = ? WHERE approval_id = ? AND consumed_at IS NULL')
          .run(nowIso, approval.approvalId);
        if (Number(res.changes) !== 1) throw new Error('APPROVAL_ALREADY_CONSUMED');
      }
      for (const s of plan.states) this.appendState(runId, s.state, s.reason, nowIso);
      const updated = this.getRunDetailForPrincipal(principalId, runId) as RunDetail;
      return { kind: 'APPLIED', run: updated };
    });
  }

  // ---- execution evidence (SW-051) -----------------------------------------

  /** Trusted in-process read of what a launch needs. Principal-bound; never exposed over HTTP. */
  getRunExecutionInput(principalId: string, runId: string): RunExecutionInput | undefined {
    const run = this.getRunDetailForPrincipal(principalId, runId);
    if (!run) return undefined;
    const r = this.db.prepare('SELECT prompt_text, idempotency_key FROM run_intents WHERE run_id = ?').get(runId) as { prompt_text: string; idempotency_key: string };
    const root = this.getProjectRoot(run.projectId);
    if (root === undefined) return undefined;
    const snap = this.db.prepare('SELECT prompt_sha256, prompt_bytes FROM prompt_snapshots WHERE run_id = ?').get(runId) as { prompt_sha256: string; prompt_bytes: number } | undefined;
    return {
      run, promptText: r.prompt_text, idempotencyKey: r.idempotency_key, projectRoot: root,
      ...(snap ? { promptSnapshotSha256: snap.prompt_sha256, promptSnapshotBytes: snap.prompt_bytes } : {}),
    };
  }

  private insertGit(runId: string, phase: 'BEFORE' | 'AFTER', g: GitObservationRow): void {
    const ok = g.status === 'OBSERVED';
    this.db
      .prepare('INSERT INTO git_observations (run_id, phase, status, failure_code, branch, head_commit, clean, dirty_json, untracked_json, observed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
      .run(runId, phase, g.status, ok ? null : g.failureCode, ok ? g.branch : null, ok ? g.headCommit : null, ok ? (g.clean ? 1 : 0) : null,
        ok ? JSON.stringify(g.dirtyFiles) : null, ok ? JSON.stringify(g.untrackedFiles) : null, g.observedAt);
  }

  /**
   * The launch commit point. In one BEGIN IMMEDIATE transaction: reads the committed run, whether it was ever launched and how many
   * other runs are active on the same project, asks `decide` (C05 policy, including the C03 recheck) and applies the plan. A LAUNCH
   * plan writes the lifecycle hops, the single launch record and the BEFORE Git observation together; only after this returns
   * LAUNCH_COMMITTED may a process be created. If anything throws, nothing is written.
   */
  commitLaunch(principalId: string, runId: string, nowIso: string, decide: (ctx: LaunchContext) => LaunchDecision): LaunchCommitResult {
    return this.immediate<LaunchCommitResult>(() => {
      const run = this.getRunDetailForPrincipal(principalId, runId);
      if (!run) return { kind: 'NOT_FOUND' };
      const alreadyLaunched = Boolean(this.db.prepare('SELECT 1 AS x FROM run_launches WHERE run_id = ?').get(runId));
      const placeholders = ACTIVE_STATES.map(() => '?').join(',');
      const other = this.db
        .prepare(`SELECT COUNT(*) AS n FROM run_intents WHERE project_id = ? AND run_id <> ? AND lifecycle_state IN (${placeholders})`)
        .get(run.projectId, runId, ...ACTIVE_STATES) as { n: number };
      const pr = this.db.prepare('SELECT prompt_text FROM run_intents WHERE run_id = ?').get(runId) as { prompt_text: string };
      const sn = this.db.prepare('SELECT prompt_sha256, prompt_bytes FROM prompt_snapshots WHERE run_id = ?').get(runId) as { prompt_sha256: string; prompt_bytes: number } | undefined;
      const plan = decide({
        run, alreadyLaunched, otherActiveRunsOnProject: other.n,
        storedPromptSha256: sha256Hex(pr.prompt_text), promptSnapshot: sn ? { sha256: sn.prompt_sha256, bytes: sn.prompt_bytes } : undefined,
      });
      if (plan.kind === 'REJECT') return { kind: 'REJECTED', code: plan.code };
      for (const s of plan.states) this.appendState(runId, s.state, s.reason, nowIso);
      if (plan.gitBefore) this.insertGit(runId, 'BEFORE', plan.gitBefore);
      if (plan.kind === 'LAUNCH') {
        const l = plan.launch;
        this.db
          .prepare('INSERT INTO run_launches (run_id, authorization_grant_id, manifest_fingerprint, executable_sha256, execution_identity, security_tier, committed_at, prompt_sha256, prompt_bytes, input_transport, code_inputs_sha256,execution_profile,consent_binding_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
          .run(runId, l.authorizationGrantId, l.manifestFingerprint, l.executableSha256, l.executionIdentity, l.securityTier, nowIso,
            l.promptSha256 ?? null, l.promptBytes ?? null, l.inputTransport ?? null, l.codeInputsSha256 ?? null,l.executionProfile??'RESTRICTED_CLI',l.consentBindingJson??null);
      }
      const updated = this.getRunDetailForPrincipal(principalId, runId) as RunDetail;
      return plan.kind === 'LAUNCH' ? { kind: 'LAUNCH_COMMITTED', run: updated } : { kind: 'FAILED', run: updated };
    });
  }

  /**
   * Records the end of a launched run atomically: lifecycle hops, normalized output events, the outcome row and the AFTER Git
   * observation. `decide` sees the committed state (a cancel may have been recorded meanwhile). A second outcome for the same run
   * violates the primary key and rolls back.
   */
  commitRunOutcome(runId: string, nowIso: string, decide: (run: RunRow) => OutcomeDecision): { kind: 'NOT_FOUND' } | { kind: 'REJECTED'; code: string } | { kind: 'RECORDED'; run: RunRow } {
    return this.immediate(() => {
      const owner = this.getRunOwnerPrincipalId(runId);
      if (owner === undefined) return { kind: 'NOT_FOUND' as const };
      const run = this.getRunForPrincipal(owner, runId) as RunRow;
      const plan = decide(run);
      if (plan.kind === 'REJECT') return { kind: 'REJECTED' as const, code: plan.code };
      for (const s of plan.states) this.appendState(runId, s.state, s.reason, nowIso);
      const ev = this.db.prepare('INSERT INTO run_output_events (run_id, sequence_no, event_id, event_kind, payload_json, native_session_id, occurred_at) VALUES (?, ?, ?, ?, ?, ?, ?)');
      plan.events.forEach((e, i) => ev.run(runId, i + 1, e.eventId, e.eventKind, JSON.stringify(e.payload), e.nativeSessionId ?? null, e.occurredAt));
      const o = plan.outcome;
      const b = (v: boolean | null): number | null => (v === null ? null : v ? 1 : 0);
      this.db
        .prepare('INSERT INTO run_outcomes (run_id, process_outcome, process_launched, exit_code, tree_terminated, child_token_verified, stdout_sha256, stdout_bytes, stdout_truncated, stderr_bytes, stderr_truncated, duration_ms, final_message, validation_status, cancellation_racing, recorded_at, stdin_status, stdin_bytes_written,observed_execution_identity,caller_token_verified,output_validated,effects_uncertain) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
        .run(runId, o.processOutcome, o.processLaunched ? 1 : 0, o.exitCode, b(o.treeTerminated), o.childTokenVerified ? 1 : 0, o.stdoutSha256, o.stdoutBytes,
          b(o.stdoutTruncated), o.stderrBytes, b(o.stderrTruncated), o.durationMs, o.finalMessage, o.validationStatus, o.cancellationRacing ? 1 : 0, nowIso, o.stdinStatus ?? null, o.stdinBytesWritten ?? null,o.observedExecutionIdentity??(o.childTokenVerified?'RESTRICTED_LOW_INTEGRITY':null),o.callerTokenVerified?1:0,o.outputValidated===undefined?null:o.outputValidated?1:0,o.effectsUncertain===undefined?null:o.effectsUncertain?1:0);
      if (plan.gitAfter) this.insertGit(runId, 'AFTER', plan.gitAfter);
      return { kind: 'RECORDED' as const, run: this.getRunForPrincipal(owner, runId) as RunRow };
    });
  }

  /** Trusted local evidence read for one exact run id (operator/report use; not exposed over HTTP). */
  getRunEvidence(runId: string): RunEvidence {
    const lifecycle = (this.db.prepare('SELECT sequence_no, state, reason, occurred_at FROM run_events WHERE run_id = ? ORDER BY sequence_no').all(runId) as Array<{ sequence_no: number; state: LifecycleStateName; reason: string | null; occurred_at: string }>)
      .map((r) => ({ sequenceNo: r.sequence_no, state: r.state, reason: r.reason, occurredAt: r.occurred_at }));
    const l = this.db.prepare('SELECT authorization_grant_id, manifest_fingerprint, executable_sha256, execution_identity, security_tier, committed_at, prompt_sha256, prompt_bytes, input_transport, code_inputs_sha256, execution_profile, consent_binding_json FROM run_launches WHERE run_id = ?').get(runId) as
      | { authorization_grant_id: string; manifest_fingerprint: string; executable_sha256: string; execution_identity: 'RESTRICTED_LOW_INTEGRITY'|'CALLER_TOKEN'; execution_profile: LaunchRecordInput['executionProfile']; consent_binding_json:string|null; security_tier: 'PATH_CHECKS_ONLY'; committed_at: string; prompt_sha256: string | null; prompt_bytes: number | null; input_transport: 'ARGV' | 'STDIN' | null; code_inputs_sha256: string | null } | undefined;
    const sn = this.db.prepare('SELECT prompt_sha256, prompt_bytes FROM prompt_snapshots WHERE run_id = ?').get(runId) as { prompt_sha256: string; prompt_bytes: number } | undefined;
    const outputEvents = (this.db.prepare('SELECT sequence_no, event_id, event_kind, payload_json, native_session_id FROM run_output_events WHERE run_id = ? ORDER BY sequence_no').all(runId) as Array<{ sequence_no: number; event_id: string; event_kind: string; payload_json: string; native_session_id: string | null }>)
      .map((r) => ({ sequenceNo: r.sequence_no, eventId: r.event_id, eventKind: r.event_kind, payload: JSON.parse(r.payload_json) as Record<string, unknown>, nativeSessionId: r.native_session_id }));
    const o = this.db.prepare('SELECT * FROM run_outcomes WHERE run_id = ?').get(runId) as Record<string, unknown> | undefined;
    const nb = (v: unknown): boolean | null => (v === null || v === undefined ? null : v === 1);
    const git = (phase: 'BEFORE' | 'AFTER'): GitObservationRow | undefined => {
      const g = this.db.prepare('SELECT * FROM git_observations WHERE run_id = ? AND phase = ?').get(runId, phase) as Record<string, unknown> | undefined;
      if (!g) return undefined;
      return g.status === 'OBSERVED'
        ? { status: 'OBSERVED', branch: String(g.branch), headCommit: String(g.head_commit), clean: g.clean === 1, dirtyFiles: JSON.parse(String(g.dirty_json)), untrackedFiles: JSON.parse(String(g.untracked_json)), observedAt: String(g.observed_at) }
        : { status: 'FAILED', failureCode: String(g.failure_code), observedAt: String(g.observed_at) };
    };
    return {
      lifecycle,
      launch: l && { authorizationGrantId: l.authorization_grant_id, manifestFingerprint: l.manifest_fingerprint, executableSha256: l.executable_sha256, executionIdentity: l.execution_identity, executionProfile:l.execution_profile, consentBindingJson:l.consent_binding_json??undefined, securityTier: l.security_tier, committedAt: l.committed_at,
        promptSha256: l.prompt_sha256 ?? undefined, promptBytes: l.prompt_bytes ?? undefined, inputTransport: l.input_transport ?? undefined, codeInputsSha256: l.code_inputs_sha256 },
      promptSnapshot: sn ? { sha256: sn.prompt_sha256, bytes: sn.prompt_bytes } : undefined,
      outputEvents,
      outcome: o && {
        processOutcome: String(o.process_outcome), processLaunched: o.process_launched === 1, exitCode: (o.exit_code as number | null) ?? null,
        treeTerminated: nb(o.tree_terminated), childTokenVerified: o.child_token_verified === 1, observedExecutionIdentity:(o.observed_execution_identity as RunOutcomeInput['observedExecutionIdentity'])??null, callerTokenVerified:o.caller_token_verified===1,outputValidated:o.output_validated===null?undefined:o.output_validated===1,effectsUncertain:o.effects_uncertain===null?undefined:o.effects_uncertain===1, stdoutSha256: (o.stdout_sha256 as string | null) ?? null,
        stdoutBytes: (o.stdout_bytes as number | null) ?? null, stdoutTruncated: nb(o.stdout_truncated), stderrBytes: (o.stderr_bytes as number | null) ?? null,
        stderrTruncated: nb(o.stderr_truncated), durationMs: (o.duration_ms as number | null) ?? null, finalMessage: (o.final_message as string | null) ?? null,
        validationStatus: o.validation_status as RunOutcomeInput['validationStatus'], cancellationRacing: o.cancellation_racing === 1, recordedAt: String(o.recorded_at),
        stdinStatus: (o.stdin_status as RunOutcomeInput['stdinStatus']) ?? null, stdinBytesWritten: (o.stdin_bytes_written as number | null) ?? null,
      },
      git: { before: git('BEFORE'), after: git('AFTER') },
    };
  }

  /**
   * SW-058: creates (once) or re-reads (idempotently) the immutable return snapshot of one run owned by `principalId`. Everything happens in one BEGIN
   * IMMEDIATE transaction on committed rows. `decide` is the C08 policy (completed, clean, bounded, untruncated); a stored snapshot whose digest no longer
   * matches its bytes, or that differs from what the committed evidence now yields, is a CONFLICT and is never overwritten or returned.
   */
  prepareReturnSnapshot(principalId: string, runId: string, nowIso: string, decide: (run: RunDetail, evidence: RunEvidence) => ReturnDecision): ReturnPrepareResult {
    return this.immediate<ReturnPrepareResult>(() => {
      const run = this.getRunDetailForPrincipal(principalId, runId);
      if (!run) return { kind: 'NOT_FOUND' };
      const plan = decide(run, this.getRunEvidence(runId));
      const row = this.db.prepare('SELECT return_id, run_id, project_id, text_sha256, text_bytes, text_content, created_at FROM return_snapshots WHERE run_id = ?').get(runId) as
        | { return_id: string; run_id: string; project_id: string; text_sha256: string; text_bytes: number; text_content: string; created_at: string } | undefined;
      if (row) {
        const snapshot: ReturnSnapshotRow = { returnId: row.return_id, runId: row.run_id, projectId: row.project_id, text: row.text_content, sha256: row.text_sha256, bytes: row.text_bytes, createdAt: row.created_at };
        if (sha256Hex(snapshot.text) !== snapshot.sha256 || Buffer.byteLength(snapshot.text, 'utf8') !== snapshot.bytes) return { kind: 'CONFLICT', code: 'RETURN_SNAPSHOT_TAMPERED' };
        if (plan.kind === 'REFUSE') return { kind: 'REFUSED', code: plan.code };
        if (plan.returnId !== snapshot.returnId || sha256Hex(plan.text) !== snapshot.sha256) return { kind: 'CONFLICT', code: 'RETURN_SNAPSHOT_CONFLICT' };
        return { kind: 'OK', snapshot, duplicate: true };
      }
      if (plan.kind === 'REFUSE') return { kind: 'REFUSED', code: plan.code };
      const sha = sha256Hex(plan.text);
      const bytes = Buffer.byteLength(plan.text, 'utf8');
      this.db
        .prepare('INSERT INTO return_snapshots (return_id, run_id, principal_id, project_id, text_sha256, text_bytes, text_content, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
        .run(plan.returnId, runId, principalId, run.projectId, sha, bytes, plan.text, nowIso);
      return { kind: 'OK', snapshot: { returnId: plan.returnId, runId, projectId: run.projectId, text: plan.text, sha256: sha, bytes, createdAt: nowIso }, duplicate: false };
    });
  }

  // ---- operator provisioning (SW-060) -------------------------------------

  insertProvisionedOperation(r: Omit<ProvisionedOperationRow, 'enabled' | 'disabledReason'>, nowIso: string): void {
    this.db
      .prepare('INSERT INTO provisioned_operations (plugin_id, operation_id, profile_id, executable_path, executable_sha256, code_inputs_json, code_inputs_sha256, manifest_fingerprint, enabled, disabled_reason, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, NULL, ?, ?)')
      .run(r.pluginId, r.operationId, r.profileId, r.executablePath, r.executableSha256, JSON.stringify(r.codeInputs), r.codeInputsSha256, r.manifestFingerprint, r.createdAt, nowIso);
  }

  listProvisionedOperations(): ProvisionedOperationRow[] {
    const rows = this.db.prepare('SELECT * FROM provisioned_operations ORDER BY plugin_id, operation_id').all() as Array<Record<string, unknown>>;
    return rows.map((x) => ({
      pluginId: String(x.plugin_id), operationId: String(x.operation_id), profileId: String(x.profile_id), executablePath: String(x.executable_path),
      executableSha256: String(x.executable_sha256), codeInputs: JSON.parse(String(x.code_inputs_json)) as string[], codeInputsSha256: (x.code_inputs_sha256 as string | null) ?? null, manifestFingerprint: String(x.manifest_fingerprint),
      enabled: x.enabled === 1, disabledReason: (x.disabled_reason as string | null) ?? null, createdAt: String(x.created_at),
    }));
  }

  /** Disabling is one-way: there is no SQL path that sets enabled back to 1. */
  disableProvisionedOperation(pluginId: string, operationId: string, reason: string, nowIso: string): boolean {
    const res = this.db
      .prepare('UPDATE provisioned_operations SET enabled = 0, disabled_reason = ?, updated_at = ? WHERE plugin_id = ? AND operation_id = ? AND enabled = 1')
      .run(reason, nowIso, pluginId, operationId);
    return Number(res.changes) === 1;
  }

  countEvents(runId: string): number {
    const r = this.db.prepare('SELECT COUNT(*) AS n FROM run_events WHERE run_id = ?').get(runId) as { n: number };
    return r.n;
  }
  // ---- coding workflow (SW-080, schema 9) -----------------------------------------------------------------------------------------------------
  insertCodingGrant(g: { grantId: string; principalId: string; projectId: string; runId: string; operation: CodingOperationName; effectClass: CodingEffectClassName; scopeJson: string; singleUse: boolean; createdAtIso: string; expiresAtIso: string }): void {
    this.db.prepare('INSERT INTO coding_grants (grant_id, principal_id, project_id, run_id, operation, effect_class, scope_json, single_use, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
      .run(g.grantId, g.principalId, g.projectId, g.runId, g.operation, g.effectClass, g.scopeJson, g.singleUse ? 1 : 0, g.createdAtIso, g.expiresAtIso);
  }

  private codingGrantOf(r: Record<string, unknown>): CodingGrantRow {
    return { grantId: String(r.grant_id), principalId: String(r.principal_id), projectId: String(r.project_id), runId: String(r.run_id), operation: r.operation as CodingOperationName, effectClass: r.effect_class as CodingEffectClassName,
      scopeJson: String(r.scope_json), singleUse: r.single_use === 1, createdAt: String(r.created_at), expiresAt: String(r.expires_at), consumedAt: (r.consumed_at as string | null) ?? null, revokedAt: (r.revoked_at as string | null) ?? null };
  }

  getCodingGrant(grantId: string): CodingGrantRow | undefined {
    const r = this.db.prepare('SELECT * FROM coding_grants WHERE grant_id = ?').get(grantId) as Record<string, unknown> | undefined;
    return r ? this.codingGrantOf(r) : undefined;
  }

  findCodingGrants(principalId: string, projectId: string, runId: string, operation: CodingOperationName): CodingGrantRow[] {
    return (this.db.prepare('SELECT * FROM coding_grants WHERE principal_id = ? AND project_id = ? AND run_id = ? AND operation = ? ORDER BY created_at').all(principalId, projectId, runId, operation) as Array<Record<string, unknown>>).map((r) => this.codingGrantOf(r));
  }

  /** Atomic single-use consumption: exactly one caller can ever win, and only while the grant is unrevoked and unexpired. */
  consumeCodingGrant(grantId: string, nowIso: string): boolean {
    return Number(this.db.prepare('UPDATE coding_grants SET consumed_at = ? WHERE grant_id = ? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at > ?').run(nowIso, grantId, nowIso).changes) > 0;
  }

  revokeCodingGrant(grantId: string, nowIso: string): boolean {
    return Number(this.db.prepare('UPDATE coding_grants SET revoked_at = ? WHERE grant_id = ? AND revoked_at IS NULL').run(nowIso, grantId).changes) > 0;
  }

  revokeCodingGrantsForRun(runId: string, nowIso: string): number {
    return Number(this.db.prepare('UPDATE coding_grants SET revoked_at = ? WHERE run_id = ? AND revoked_at IS NULL').run(nowIso, runId).changes);
  }

  /** Returns 'DUPLICATE' (same run and digest already stored: a replay) instead of inserting a second row. */
  insertCodingProposal(p: { proposalId: string; runId: string; projectId: string; principalId: string; digest: string; baseHead: string; canonicalJson: string; effectJson: string; createdAtIso: string }): 'OK' | 'DUPLICATE' {
    try {
      this.db.prepare("INSERT INTO coding_proposals (proposal_id, run_id, project_id, principal_id, digest, base_head, canonical_json, effect_json, status, created_at, status_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'SUBMITTED', ?, ?)")
        .run(p.proposalId, p.runId, p.projectId, p.principalId, p.digest, p.baseHead, p.canonicalJson, p.effectJson, p.createdAtIso, p.createdAtIso);
      return 'OK';
    } catch (e) {
      if (/UNIQUE/i.test(String((e as Error).message))) return 'DUPLICATE';
      throw e;
    }
  }

  private codingProposalOf(r: Record<string, unknown>): CodingProposalRow {
    return { proposalId: String(r.proposal_id), runId: String(r.run_id), projectId: String(r.project_id), principalId: String(r.principal_id), digest: String(r.digest), baseHead: String(r.base_head),
      canonicalJson: String(r.canonical_json), effectJson: String(r.effect_json), status: r.status as CodingProposalStatus, createdAt: String(r.created_at), statusAt: String(r.status_at) };
  }

  getCodingProposal(proposalId: string): CodingProposalRow | undefined {
    const r = this.db.prepare('SELECT * FROM coding_proposals WHERE proposal_id = ?').get(proposalId) as Record<string, unknown> | undefined;
    return r ? this.codingProposalOf(r) : undefined;
  }

  /** A committed reservation precedes every transport mutation. An unfinished reservation is uncertain and is never dispatched again. */
  reserveCodingAction(proposalId: string, action: string, digest: string, at: string): 'NEW' | 'EXISTING' | 'CONFLICT' {
    return this.immediate(() => {
      const old = this.db.prepare('SELECT digest FROM coding_actions WHERE proposal_id = ? AND action = ?').get(proposalId, action) as { digest: string } | undefined;
      if (old) return old.digest === digest ? 'EXISTING' : 'CONFLICT';
      this.db.prepare('INSERT INTO coding_actions(proposal_id, action, digest, started_at) VALUES (?, ?, ?, ?)').run(proposalId, action, digest, at);
      return 'NEW';
    });
  }
  finishCodingAction(proposalId: string, action: string, result: unknown): void {
    this.db.prepare('UPDATE coding_actions SET result_json = ? WHERE proposal_id = ? AND action = ? AND result_json IS NULL').run(JSON.stringify(result), proposalId, action);
  }
  readCodingActions(proposalId: string): { action: string; startedAt: string; result: unknown | null }[] {
    const rows = this.db.prepare('SELECT action, started_at, result_json FROM coding_actions WHERE proposal_id = ? ORDER BY started_at').all(proposalId) as { action: string; started_at: string; result_json: string | null }[];
    return rows.map((r) => ({ action: r.action, startedAt: r.started_at, result: r.result_json === null ? null : JSON.parse(r.result_json) as unknown }));
  }

  unresolvedReviewedPatches(): string[] {
    return (this.db.prepare("SELECT proposal_id FROM coding_actions WHERE action='reviewed_apply' AND result_json IS NULL").all() as { proposal_id: string }[]).map(r => r.proposal_id);
  }
  unresolvedReviewedCommits(): string[] { return (this.db.prepare("SELECT proposal_id FROM coding_actions WHERE action='reviewed_commit' AND result_json IS NULL").all() as {proposal_id:string}[]).map(r=>r.proposal_id); }

  findCodingProposalsByRun(runId: string): CodingProposalRow[] {
    return (this.db.prepare('SELECT * FROM coding_proposals WHERE run_id = ? ORDER BY created_at').all(runId) as Array<Record<string, unknown>>).map((r) => this.codingProposalOf(r));
  }
  findRecoverableCodingProposals(): string[] {
    return (this.db.prepare("SELECT proposal_id FROM coding_proposals WHERE status IN ('APPLYING', 'APPLY_UNCERTAIN')").all() as { proposal_id: string }[]).map((r) => r.proposal_id);
  }

  /** Compare-and-set: moves the status only from one of the expected current states. Returns false when the proposal is in any other state (a concurrent or replayed transition). */
  transitionCodingProposal(proposalId: string, from: readonly CodingProposalStatus[], to: CodingProposalStatus, nowIso: string): boolean {
    const marks = from.map(() => '?').join(',');
    return Number(this.db.prepare(`UPDATE coding_proposals SET status = ?, status_at = ? WHERE proposal_id = ? AND status IN (${marks})`).run(to, nowIso, proposalId, ...from).changes) > 0;
  }

  /** Appends one hash-chained record (the chain head is read and extended inside one immediate transaction). Detail must be content-free and small. */
  appendCodingEvent(e: { at: string; runId: string; subjectKind: 'GRANT' | 'PROPOSAL' | 'APPLY' | 'TEST' | 'GIT' | 'COMMIT'; subjectId: string; event: string; decision?: 'ALLOWED' | 'DENIED'; detail?: Record<string, string | number | boolean | null> }): number {
    const detailJson = JSON.stringify(e.detail ?? {});
    return this.immediate(() => {
      const head = this.db.prepare('SELECT record_sha256 FROM coding_events ORDER BY seq DESC LIMIT 1').get() as { record_sha256: string } | undefined;
      const prev = head?.record_sha256 ?? CODING_CHAIN_GENESIS;
      const body = JSON.stringify([e.at, e.runId, e.subjectKind, e.subjectId, e.event, e.decision ?? null, detailJson, prev]);
      const rec = createHash('sha256').update(body).digest('hex');
      const r = this.db.prepare('INSERT INTO coding_events (at, run_id, subject_kind, subject_id, event, decision, detail_json, prev_sha256, record_sha256) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING seq')
        .get(e.at, e.runId, e.subjectKind, e.subjectId, e.event, e.decision ?? null, detailJson, prev, rec) as { seq: number | bigint };
      return Number(r.seq);
    });
  }

  /** The raw verified summary of a finished coding workflow, stored once and never changed (Copy Result serves exactly these bytes). */
  insertCodingResult(r: { resultId: string; runId: string; principalId: string; proposalId: string; text: string; createdAtIso: string; kind?: CodingResultRow['kind'] }): CodingResultRow | 'DUPLICATE' {
    const sha = sha256Hex(r.text); const bytes = Buffer.byteLength(r.text, 'utf8');
    try {
      this.db.prepare('INSERT INTO coding_results (result_id, run_id, principal_id, proposal_id, text_sha256, text_bytes, text_content, created_at, kind) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)').run(r.resultId, r.runId, r.principalId, r.proposalId, sha, bytes, r.text, r.createdAtIso, r.kind ?? 'VERIFIED_CODING_RESULT');
    } catch (e) { if (/UNIQUE/i.test(String((e as Error).message))) return 'DUPLICATE'; throw e; }
    return { resultId: r.resultId, runId: r.runId, principalId: r.principalId, proposalId: r.proposalId, sha256: sha, bytes, text: r.text, createdAt: r.createdAtIso, kind: r.kind ?? 'VERIFIED_CODING_RESULT' };
  }
  hasCodingResult(principalId: string, proposalId: string): boolean { return !!this.db.prepare('SELECT 1 FROM coding_results WHERE principal_id = ? AND proposal_id = ?').get(principalId, proposalId); }

  getCodingResultForPrincipal(principalId: string, proposalId: string, kind?: CodingResultKindV1): CodingResultRow | undefined {
    const r = (kind ? this.db.prepare('SELECT * FROM coding_results WHERE proposal_id = ? AND principal_id = ? AND kind = ?').get(proposalId, principalId, kind)
      : this.db.prepare("SELECT * FROM coding_results WHERE proposal_id = ? AND principal_id = ? AND kind != 'APPLIED_UNTESTED_RESULT' ORDER BY created_at LIMIT 1").get(proposalId, principalId)) as Record<string, unknown> | undefined;
    if (!r) return undefined;
    const row: CodingResultRow = { resultId: String(r.result_id), runId: String(r.run_id), principalId: String(r.principal_id), proposalId: String(r.proposal_id), sha256: String(r.text_sha256), bytes: Number(r.text_bytes), text: String(r.text_content), createdAt: String(r.created_at), kind: r.kind as CodingResultRow['kind'] };
    return sha256Hex(row.text) === row.sha256 && Buffer.byteLength(row.text, 'utf8') === row.bytes ? row : undefined; // a row that fails its own digest is not served
  }

  /** SW-097 bounded read-only projection from existing tables. No raw output payloads or coding details. */
  activityRows(runId: string): {
    lifecycle: {seq:number;ts:string;state:string}[];
    execution: {seq:number;ts:string;kind:string;stage:string|null;data:string}[];
    coding: {seq:number;ts:string;event:string;decision:string|null}[];
    cursor:string; truncated:boolean;
  } {
    const lifecycle = this.db.prepare('SELECT sequence_no AS seq, occurred_at AS ts, state FROM run_events WHERE run_id = ? ORDER BY sequence_no DESC LIMIT 81').all(runId) as {seq:number;ts:string;state:string}[];
    const execution = this.db.prepare('SELECT seq, ts, kind, stage, data FROM execution_evidence_events WHERE run_id = ? ORDER BY seq DESC LIMIT 81').all(runId) as {seq:number;ts:string;kind:string;stage:string|null;data:string}[];
    const coding = this.db.prepare('SELECT seq, at AS ts, event, decision FROM coding_events WHERE run_id = ? ORDER BY seq DESC LIMIT 81').all(runId) as {seq:number;ts:string;event:string;decision:string|null}[];
    return { cursor: `${lifecycle[0]?.seq ?? 0}:${execution[0]?.seq ?? 0}:${coding[0]?.seq ?? 0}`, truncated: [lifecycle,execution,coding].some(a => a.length > 80), lifecycle:lifecycle.slice(0,80), execution:execution.slice(0,80), coding:coding.slice(0,80) };
  }

  /** Revision-only read: indexed source heads, without fetching event bodies. */
  activityCursor(runId:string): string {
    const r=this.db.prepare('SELECT (SELECT COALESCE(MAX(sequence_no),0) FROM run_events WHERE run_id=?) AS l, (SELECT COALESCE(MAX(seq),0) FROM execution_evidence_events WHERE run_id=?) AS e, (SELECT COALESCE(MAX(seq),0) FROM coding_events WHERE run_id=?) AS c').get(runId,runId,runId) as {l:number;e:number;c:number};
    return `${r.l}:${r.e}:${r.c}`;
  }

  readCodingEvents(filter?: { runId?: string; subjectId?: string }): CodingEventRow[] {
    const rows = (filter?.runId !== undefined
      ? this.db.prepare('SELECT * FROM coding_events WHERE run_id = ? ORDER BY seq').all(filter.runId)
      : filter?.subjectId !== undefined ? this.db.prepare('SELECT * FROM coding_events WHERE subject_id = ? ORDER BY seq').all(filter.subjectId)
      : this.db.prepare('SELECT * FROM coding_events ORDER BY seq').all()) as Array<Record<string, unknown>>;
    return rows.map((r) => ({ seq: Number(r.seq), at: String(r.at), runId: String(r.run_id), subjectKind: String(r.subject_kind), subjectId: String(r.subject_id), event: String(r.event), decision: (r.decision as 'ALLOWED' | 'DENIED' | null) ?? null,
      detailJson: String(r.detail_json), prevSha256: String(r.prev_sha256), recordSha256: String(r.record_sha256) }));
  }

  /** Recomputes the whole chain. ok=false names the first sequence number that does not verify. */
  verifyCodingChain(): { ok: boolean; records: number; brokenAtSeq: number | null } {
    let prev = CODING_CHAIN_GENESIS; let n = 0;
    for (const r of this.readCodingEvents()) {
      const body = JSON.stringify([r.at, r.runId, r.subjectKind, r.subjectId, r.event, r.decision, r.detailJson, prev]);
      if (r.prevSha256 !== prev || r.recordSha256 !== createHash('sha256').update(body).digest('hex')) return { ok: false, records: n, brokenAtSeq: r.seq };
      prev = r.recordSha256; n += 1;
    }
    return { ok: true, records: n, brokenAtSeq: null };
  }
}
