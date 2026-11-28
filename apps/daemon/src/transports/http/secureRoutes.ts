import type {RemoteCliExecution} from '../../runs/remoteCliExecution.js';
import { z } from 'zod';
import type { InstalledCliRegistrations } from '../../plugins/registry/installedCliRegistration.js';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import {
  InstalledCliReviewRequestSchema,
  CommandCenterRequestSchema,
  PairCompleteRequestV1Schema,
  ApproveRunRequestV1Schema,
  CancelPendingRunRequestV1Schema,
  RunDecisionResponseV1Schema,
  PairCompleteResponseV1Schema,
  PrepareIntentRequestStdinV1Schema,
  PrepareIntentResponseV1Schema,
  RunCancelAcceptedResponseV1Schema,
  PROMPT_MAX_UTF8_BYTES,
  PROMPT_MAX_UTF8_BYTES_STDIN_V1,
  RunStatusResponseV1Schema,
  RunStatusReadRequestV1Schema,
  PrepareReturnRequestV1Schema,
  ReturnSnapshotResponseV1Schema,
  SCHEMA_VERSION_V1,
  CORRELATION_HEADER,
  newCorrelationId,
  validCorrelationId,
  type FieldIssue,
  type FieldReason,
} from '@my-centcom/contracts';
import type { ZodError } from 'zod';
import { PairedAuthority } from '../../projects/pairedAuthority.js';
import { DurableIntentCoordinator, IdempotencyConflictError } from '../../runs/durableIntentCoordinator.js';
import type { SqliteLedger } from '../../storage/sqliteLedger.js';
import { decideReturnSnapshot } from '../../artifacts/returnSnapshots.js';
import { DiagnosticLog } from '../../storage/diagnosticLog.js';
import type { WorkflowService } from '../../runs/workflowService.js';
import type { CodingWorkflowService } from '../../runs/codingWorkflowService.js';
import { WORKFLOW_BROWSER_PATHS, registerWorkflowRoutes } from './workflowRoutes.js';

/** Secure-mode body limit (bytes). */
export const SECURE_HTTP_BODY_LIMIT_BYTES = 65536;

/**
 * SW-053: OPAQUE port to whatever trusted composition runs approved work. The HTTP layer knows nothing about drivers, processes or
 * paths: it only reports "this principal's run was just queued" and "this principal asks to cancel this run". Ownership, re-authorization
 * at launch, durable intent and process supervision all live behind the port. Absent = the secure daemon launches nothing (B02 behaviour).
 */
export interface QueuedRunLauncher {
  /** Fire-and-forget after an approval committed QUEUED. Must not throw; failures are recorded by the owner, never surfaced here. */
  launch(principalId: string, runId: string): void;
  /** Cancel a run that is running in this process. 'NOT_EXECUTING' means nothing here owns it (the caller keeps the normal 409). */
  cancel(principalId: string, runId: string): Promise<'REQUESTED' | 'NOT_EXECUTING' | 'NOT_FOUND'>;
}

/** Deliberately narrow: no driver, shell command or process host is accepted; execution is reachable only through the opaque launcher port. */
export interface SecureDependencies {
  installedCli?: InstalledCliRegistrations;
  remoteCli?:RemoteCliExecution;
  authority: PairedAuthority;
  coordinator: DurableIntentCoordinator;
  ledger: SqliteLedger;
  launcher?: QueuedRunLauncher;
  /** SW-062: the daemon's diagnostic log. Absent = a memory-only log (nothing is written to disk). */
  diag?: DiagnosticLog;
  /** Trusted per-operation prompt ceiling in UTF-8 bytes; the default (16384) applies when absent or for any other answer. */
  promptCapBytes?: (pluginId: string, operationId: string) => number;
  /** SW-062: the durable capture/run/return workflow. Absent = the workflow routes are not registered (B02-B05 behaviour). */
  workflow?: WorkflowService;
  codingWorkflow?: () => Promise<CodingWorkflowService>;
}

const BEARER = /^Bearer ([A-Za-z0-9_-]{1,512})$/;

/** Per-request diagnostic context (SW-062). Keyed by the request object so nothing is stored on the wire or in shared state. */
interface ReqCtx { corr: string; startedAt: number; code?: string; detail?: Record<string, unknown>; principalId?: string }
const ctxs = new WeakMap<object, ReqCtx>();
const ctxOf = (req: FastifyRequest): ReqCtx => {
  let c = ctxs.get(req);
  if (!c) { c = { corr: validCorrelationId(req.headers[CORRELATION_HEADER]) ?? newCorrelationId(), startedAt: Date.now() }; ctxs.set(req, c); }
  return c;
};

/** `fields` (names + a fixed reason vocabulary, never values) is the only extra the wire body ever carries. `detail` is for the private log only. */
function fail(reply: FastifyReply, status: number, code: string, extra?: { fields?: FieldIssue[]; detail?: Record<string, unknown> }) {
  const c = ctxOf(reply.request);
  c.code = code;
  if (extra?.detail) c.detail = extra.detail;
  return reply.code(status).header('cache-control', 'no-store').send({ error: { code, ...(extra?.fields && extra.fields.length > 0 ? { fields: extra.fields } : {}) } });
}

/** Safe field-level detail from a Zod error: field names and a fixed reason only. The received value is NEVER read. */
export function fieldIssues(err: ZodError): FieldIssue[] {
  const out: FieldIssue[] = [];
  for (const i of err.issues) {
    const base = i.path.map((p) => (typeof p === 'number' ? `[${p}]` : String(p))).join('.').split('.[').join('[');
    const add = (field: string, reason: FieldReason): void => { if (out.length < 8 && !out.some((o) => o.field === field)) out.push({ field: (field || '(body)').slice(0, 64), reason }); };
    const x = i as unknown as { code: string; minimum?: number | bigint; origin?: string; keys?: string[]; message?: string };
    if (x.code === 'unrecognized_keys') { for (const k of x.keys ?? []) add(base ? `${base}.${k}` : k, 'UNEXPECTED_FIELD'); continue; }
    if (x.code === 'invalid_type') add(base, /received undefined/i.test(x.message ?? '') ? 'MISSING' : 'WRONG_TYPE');
    else if (x.code === 'too_small') add(base, Number(x.minimum) <= 1 && x.origin === 'string' ? 'EMPTY' : 'TOO_SHORT');
    else if (x.code === 'too_big') add(base, 'TOO_LONG');
    else if (x.code === 'invalid_value') add(base, 'NOT_ALLOWED');
    else add(base, 'BAD_FORMAT');
  }
  return out;
}

const validationFail = (reply: FastifyReply, err: ZodError) => {
  const fields = fieldIssues(err);
  return fail(reply, 400, 'VALIDATION_FAILED', { fields, detail: { fields: fields.map((f) => `${f.field}:${f.reason}`).join(',') } });
};

function originOf(req: FastifyRequest): string | undefined {
  const o = req.headers.origin;
  return typeof o === 'string' ? o : undefined;
}

function bearerOf(req: FastifyRequest): string | undefined {
  const h = req.headers.authorization;
  if (typeof h !== 'string') return undefined;
  const m = BEARER.exec(h);
  return m ? m[1] : undefined;
}

/** Echo only an exact, already-known extension origin; never '*' and never a reflected foreign origin. */
function allowOrigin(reply: FastifyReply, origin: string): void {
  reply
    .header('access-control-allow-origin', origin)
    .header('vary', 'Origin');
}

export function registerSecureRoutes(app: FastifyInstance, deps: SecureDependencies): void {
  const { authority, coordinator, launcher } = deps;
  const diag = deps.diag ?? new DiagnosticLog();
  const routeOp = (req: FastifyRequest): string => `${req.method} ${req.routeOptions?.url ?? '(unmatched)'}`;
  const note = (req: FastifyRequest, level: 'DEBUG' | 'INFO' | 'WARN' | 'ERROR', component: 'AUTH' | 'RUN' | 'SNAPSHOT' | 'DAEMON', operation: string, event: string, outcome: 'OK' | 'FAILED' | 'DENIED' | 'REFUSED', meta?: Record<string, unknown>): void => {
    diag.log(level, component, operation, event, { correlationId: ctxOf(req).corr, outcome, ...(meta ? { meta } : {}) });
  };

  // SW-062: every request gets (or keeps, when well-formed) a correlation id, echoed on the response; one summary event per request.
  app.addHook('onRequest', async (req, reply) => {
    const c = ctxOf(req);
    reply.header(CORRELATION_HEADER, c.corr).header('access-control-expose-headers', CORRELATION_HEADER);
  });
  app.addHook('onResponse', async (req, reply) => {
    const c = ctxOf(req);
    const status = reply.statusCode;
    const level = status >= 500 ? 'ERROR' : status >= 400 ? 'WARN' : 'INFO';
    diag.log(level, 'DAEMON', routeOp(req), c.code ?? 'HTTP_RESPONSE', {
      correlationId: c.corr, outcome: status < 400 ? 'OK' : 'FAILED', elapsedMs: Date.now() - c.startedAt, meta: { status, ...(c.detail ?? {}) },
    });
  });

  app.setErrorHandler((err, req, reply) => {
    const status = (err as { statusCode?: number }).statusCode;
    if (status === 413) return fail(reply, 413, 'PAYLOAD_TOO_LARGE');
    if (status === 400 || status === 415) return fail(reply, 400, 'MALFORMED_REQUEST');
    // An unknown internal failure is logged with its error class only (never its message, which may hold paths or content) and stays INTERNAL_ERROR.
    note(req, 'ERROR', 'DAEMON', routeOp(req), 'INTERNAL_ERROR', 'FAILED', { errorClass: (err as Error)?.name ?? 'Error' });
    return fail(reply, 500, 'INTERNAL_ERROR');
  });
  app.setNotFoundHandler((_req, reply) => fail(reply, 404, 'NOT_FOUND'));

  app.get('/health', async (_req, reply) => reply.header('cache-control', 'no-store').send({ status: 'ok' }));

  const preflightPaths = ['/v1/connected-tools/center', '/v1/connected-tools/trusted', '/v1/connected-tools', '/v1/pairing/complete', '/v1/runs/prepare', '/v1/runs/:runId', '/v1/runs/:runId/status', '/v1/runs/:runId/return', '/v1/runs/:runId/approve', '/v1/runs/:runId/cancel', ...(deps.workflow ? WORKFLOW_BROWSER_PATHS : [])];
  for (const path of preflightPaths) {
    app.options(path, async (req, reply) => {
      const origin = originOf(req);
      // Pairing state must not be observable: every well-formed extension origin gets the identical
      // preflight answer whether or not it is paired. Real requests still need exact Origin and bearer.
      if (!PairedAuthority.isValidExtensionOrigin(origin)) return fail(reply, 403, 'ORIGIN_DENIED');
      allowOrigin(reply, origin);
      return reply
        .code(204)
        .header('access-control-allow-methods', path === '/v1/runs/:runId' ? 'GET' : 'POST')
        .header('access-control-allow-headers', `authorization, content-type, ${CORRELATION_HEADER}`)
        .header('access-control-max-age', '60')
        .send();
    });
  }

  app.post('/v1/connected-tools/center',async(req,reply)=>{
    const principal=authenticate(req,reply);if(!principal)return reply;
    const input=CommandCenterRequestSchema.safeParse(req.body);if(!input.success)return validationFail(reply,input.error);
    if(!deps.remoteCli)return fail(reply,409,'CAPABILITY_UNAVAILABLE');
    try{return reply.header('cache-control','no-store').send(await deps.remoteCli.commandCenter(principal.principalId,input.data));}
    catch{return fail(reply,409,'REGISTRATION_REFUSED');}
  });

  app.post('/v1/connected-tools/trusted',async(req,reply)=>{
    const principal=authenticate(req,reply);if(!principal)return reply;
    const input=InstalledCliReviewRequestSchema.safeParse(req.body);if(!input.success)return validationFail(reply,input.error);
    if(!deps.remoteCli)return fail(reply,409,'CAPABILITY_UNAVAILABLE');
    try{
      if(input.data.action==='qualify'){if(!deps.installedCli)return fail(reply,409,'CAPABILITY_UNAVAILABLE');await deps.installedCli.qualifyFromLocalWitness(principal.principalId,input.data.toolId);}
      if(input.data.action==='consent')await deps.remoteCli.consent(principal.principalId,input.data);
      if(input.data.action==='approve-action'){
        const result=deps.remoteCli.approveAction(principal.principalId,input.data.principalId,input.data.runId,input.data.fingerprint);
        if(result.kind!=='OK')return fail(reply,409,'APPROVAL_DENIED');
      }
      return reply.header('cache-control','no-store').send(deps.remoteCli.localReview(principal.principalId));
    }catch{return fail(reply,409,'REGISTRATION_REFUSED');}
  });

  app.post('/v1/connected-tools', async(req,reply)=>{
    const principal=authenticate(req,reply);if(!principal)return reply;
    const parsed=z.strictObject({schemaVersion:z.literal(1),action:z.enum(['discover','list','review','disable','revoke','enable']),toolId:z.string().regex(/^[A-Za-z0-9._-]{1,128}$/).optional()}).safeParse(req.body);
    if(!parsed.success)return validationFail(reply,parsed.error);
    if(!deps.installedCli)return fail(reply,409,'CAPABILITY_UNAVAILABLE');
    try{if(parsed.data.action==='discover')await deps.installedCli.discoverSelected(principal.principalId);
      else if(parsed.data.action!=='list'){if(!parsed.data.toolId)return fail(reply,400,'INVALID_PAYLOAD');await deps.installedCli.decide(principal.principalId,parsed.data.toolId,parsed.data.action);}
      return reply.header('cache-control','no-store').send({schemaVersion:1,tools:await deps.installedCli.list(principal.principalId)});
    }catch{return fail(reply,409,'REGISTRATION_REFUSED');}
  });

  app.post('/v1/pairing/complete', async (req, reply) => {
    const origin = originOf(req);
    if (!PairedAuthority.isValidExtensionOrigin(origin)) return fail(reply, 403, 'ORIGIN_DENIED');
    const body = PairCompleteRequestV1Schema.safeParse(req.body);
    if (!body.success) return validationFail(reply, body.error);
    const res = authority.completePairing(body.data.challengeId, body.data.code, origin);
    if (!res.ok) {
      // The wire answer is identical for every refusal (no oracle). The precise internal reason goes to the PRIVATE log only.
      note(req, 'WARN', 'AUTH', 'pairing.complete', 'PAIRING_DENIED', 'DENIED', { internalReason: res.reason, challengeId: body.data.challengeId });
      return fail(reply, 403, 'PAIRING_DENIED', { detail: { internalReason: res.reason } });
    }
    note(req, 'INFO', 'AUTH', 'pairing.complete', 'PAIRING_COMPLETED', 'OK', { principalId: res.principalId });
    allowOrigin(reply, origin);
    return reply.code(200).header('cache-control', 'no-store').send(
      PairCompleteResponseV1Schema.parse({
        schemaVersion: SCHEMA_VERSION_V1,
        principalId: res.principalId,
        bearerToken: res.bearerToken,
        pairedOrigin: res.pairedOrigin,
        expiresAt: res.expiresAt,
      })
    );
  });

  function authenticate(req: FastifyRequest, reply: FastifyReply) {
    const auth = authority.authenticate(bearerOf(req), originOf(req));
    if (!auth.ok) {
      note(req, 'WARN', 'AUTH', routeOp(req), auth.reason, 'DENIED');
      fail(reply, auth.reason === 'ORIGIN_DENIED' ? 403 : 401, auth.reason === 'ORIGIN_DENIED' ? 'ORIGIN_DENIED' : 'UNAUTHENTICATED');
      return undefined;
    }
    allowOrigin(reply, auth.principal.origin);
    ctxOf(req).principalId = auth.principal.principalId;
    return auth.principal;
  }

  app.post('/v1/runs/prepare', async (req, reply) => {
    const principal = authenticate(req, reply);
    if (!principal) return reply;
    // Parse with the largest legal ceiling, then apply the per-operation cap: a larger prompt is accepted only for an operation the trusted
    // composition says allows it. Oversize never reaches the coordinator and is never truncated. Total body stays under the 64 KiB limit.
    const body = PrepareIntentRequestStdinV1Schema.safeParse(req.body);
    if (!body.success) return validationFail(reply, body.error);
    const r = body.data;
    const cap = deps.promptCapBytes?.(r.pluginId, r.operationId);
    const allowed = cap !== undefined && Number.isInteger(cap) && cap > PROMPT_MAX_UTF8_BYTES ? Math.min(cap, PROMPT_MAX_UTF8_BYTES_STDIN_V1) : PROMPT_MAX_UTF8_BYTES;
    if (Buffer.byteLength(r.params.prompt, 'utf8') > allowed) return fail(reply, 400, 'VALIDATION_FAILED');
    if (!authority.authorize(principal.principalId, r.projectId, r.pluginId, r.operationId)) {
      note(req, 'WARN', 'AUTH', 'run.prepare', 'GRANT_DENIED', 'DENIED', { principalId: principal.principalId, projectId: r.projectId, pluginId: r.pluginId, operationId: r.operationId });
      return fail(reply, 403, 'GRANT_DENIED');
    }
    try {
      const out = coordinator.prepareIntent(principal.principalId, r);
      note(req, 'INFO', 'RUN', 'run.prepare', out.duplicate ? 'RUN_PREPARE_DUPLICATE' : 'RUN_PREPARED', 'OK', { runId: out.runId, pluginId: r.pluginId, operationId: r.operationId });
      return reply.code(out.duplicate ? 200 : 202).header('cache-control', 'no-store').send(
        PrepareIntentResponseV1Schema.parse({
          schemaVersion: SCHEMA_VERSION_V1,
          requestId: r.requestId,
          runId: out.runId,
          lifecycleState: 'AWAITING_USER_APPROVAL',
          duplicate: out.duplicate,
          createdAt: out.createdAt,
        })
      );
    } catch (err) {
      if (err instanceof IdempotencyConflictError) return fail(reply, 409, 'IDEMPOTENCY_CONFLICT');
      throw err;
    }
  });

  /** Read-only status lookup shared by GET and POST: same principal scoping, same 404, same serializer. */
  function sendStatus(reply: FastifyReply, principalId: string, runId: string) {
    const run = coordinator.getStatus(principalId, runId);
    if (!run) return fail(reply, 404, 'NOT_FOUND');
    return reply.code(200).header('cache-control', 'no-store').send(
      RunStatusResponseV1Schema.parse({
        schemaVersion: SCHEMA_VERSION_V1,
        runId: run.runId,
        lifecycleState: run.lifecycleState,
        createdAt: run.createdAt,
        updatedAt: run.updatedAt,
      })
    );
  }

  app.get('/v1/runs/:runId', async (req, reply) => {
    const principal = authenticate(req, reply);
    if (!principal) return reply;
    const { runId } = req.params as { runId: string };
    return sendStatus(reply, principal.principalId, runId);
  });

  // Extension-compatible status: a JSON POST makes Chromium attach the exact extension Origin that the GET
  // form never receives. Authentication and non-disclosure are identical; nothing is written.
  app.post('/v1/runs/:runId/status', async (req, reply) => {
    const principal = authenticate(req, reply);
    if (!principal) return reply;
    const body = RunStatusReadRequestV1Schema.safeParse(req.body);
    if (!body.success) return validationFail(reply, body.error);
    const { runId } = req.params as { runId: string };
    return sendStatus(reply, principal.principalId, runId);
  });

  // B05: prepare (or idempotently re-read) the immutable return snapshot of one COMPLETED run owned by the caller. A JSON POST so Chromium attaches the
  // exact extension Origin. It creates no run and starts nothing; it only stores and returns the run's reported final text, and only to its owner.
  app.post('/v1/runs/:runId/return', async (req, reply) => {
    const principal = authenticate(req, reply);
    if (!principal) return reply;
    const body = PrepareReturnRequestV1Schema.safeParse(req.body);
    if (!body.success) return validationFail(reply, body.error);
    const { runId } = req.params as { runId: string };
    const run = deps.ledger.getRunDetailForPrincipal(principal.principalId, runId);
    if (!run) return fail(reply, 404, 'NOT_FOUND'); // foreign and unknown runs are indistinguishable
    // The result is project data: the caller must STILL hold a current grant for the operation that produced it.
    if (!authority.authorize(principal.principalId, run.projectId, run.pluginId, run.operationId)) {
      note(req, 'WARN', 'AUTH', 'run.return', 'GRANT_DENIED', 'DENIED', { runId, principalId: principal.principalId });
      return fail(reply, 403, 'GRANT_DENIED');
    }
    const out = deps.ledger.prepareReturnSnapshot(principal.principalId, runId, new Date().toISOString(), (r, ev) => decideReturnSnapshot(r.runId, r.lifecycleState, ev));
    switch (out.kind) {
      case 'NOT_FOUND': return fail(reply, 404, 'NOT_FOUND');
      case 'REFUSED': return fail(reply, 409, 'RETURN_NOT_AVAILABLE', { detail: { runId } });
      case 'CONFLICT': return fail(reply, 409, 'RETURN_CONFLICT', { detail: { runId } });
      case 'OK':
        note(req, 'INFO', 'SNAPSHOT', 'run.return', out.duplicate ? 'RETURN_REREAD' : 'RETURN_PREPARED', 'OK', { runId, bytes: out.snapshot.bytes, sha256: out.snapshot.sha256 });
        // SW-062: a run that came from a durable capture gets its ORIGIN return target (the tab/document of the gesture) recorded once.
        if (deps.workflow) { try { deps.workflow.ensureOriginTarget(principal.principalId, out.snapshot); } catch { note(req, 'WARN', 'SNAPSHOT', 'run.return', 'RETURN_TARGET_UNAVAILABLE', 'FAILED', { runId }); } }
        return reply.code(out.duplicate ? 200 : 201).header('cache-control', 'no-store').send(
          ReturnSnapshotResponseV1Schema.parse({
            schemaVersion: SCHEMA_VERSION_V1, returnId: out.snapshot.returnId, runId: out.snapshot.runId, text: out.snapshot.text, sha256: out.snapshot.sha256,
            bytes: out.snapshot.bytes, provenance: 'RUN_FINAL_MESSAGE_AGENT_REPORTED', createdAt: out.snapshot.createdAt, duplicate: out.duplicate,
          })
        );
    }
  });

  function sendDecision(reply: FastifyReply, out: ReturnType<DurableIntentCoordinator['approveRun']>, action: 'approve' | 'cancel') {
    const req = reply.request;
    switch (out.kind) {
      case 'NOT_FOUND': return fail(reply, 404, 'NOT_FOUND', { detail: { action } });
      case 'DENIED': note(req, 'WARN', 'AUTH', `run.${action}`, out.code, 'DENIED'); return fail(reply, 403, out.code, { detail: { action } });
      case 'CONFLICT': return fail(reply, 409, 'STATE_CONFLICT', { detail: { action } });
      case 'OK':
        note(req, 'INFO', 'RUN', `run.${action}`, action === 'approve' ? 'RUN_APPROVED' : 'RUN_CANCELLED', 'OK', { runId: out.runId, state: out.lifecycleState, duplicate: out.duplicate });
        return reply.code(200).header('cache-control', 'no-store').send(
          RunDecisionResponseV1Schema.parse({
            schemaVersion: SCHEMA_VERSION_V1,
            runId: out.runId,
            lifecycleState: out.lifecycleState,
            updatedAt: out.updatedAt,
            duplicate: out.duplicate,
          })
        );
    }
  }

  app.post('/v1/runs/:runId/approve', async (req, reply) => {
    const principal = authenticate(req, reply);
    if (!principal) return reply;
    const body = ApproveRunRequestV1Schema.safeParse(req.body);
    if (!body.success) return validationFail(reply, body.error);
    const { runId } = req.params as { runId: string };
    const out = coordinator.approveRun(principal.principalId, runId, body.data.approvalId, body.data.approvalCode);
    // Only the first approval that committed QUEUED hands the run to the launcher; a replayed approval never relaunches.
    if (launcher && out.kind === 'OK' && out.lifecycleState === 'QUEUED' && !out.duplicate) {
      try { launcher.launch(principal.principalId, runId); note(req, 'INFO', 'RUN', 'run.launch', 'RUN_LAUNCH_REQUESTED', 'OK', { runId }); } catch { note(req, 'ERROR', 'RUN', 'run.launch', 'RUN_LAUNCH_FAILED', 'FAILED', { runId }); /* the owner records launch failures; the approval already committed */ }
    }
    return sendDecision(reply, out, 'approve');
  });

  registerWorkflowRoutes(app, {
    diag,
    authority, coordinator, ledger: deps.ledger, ...(deps.codingWorkflow ? { codingWorkflow: deps.codingWorkflow } : {}), ...(deps.workflow ? { workflow: deps.workflow } : {}), ...(launcher ? { launcher } : {}),
    h: { authenticate, fail, validationFail, note },
  });

  app.post('/v1/runs/:runId/cancel', async (req, reply) => {
    const principal = authenticate(req, reply);
    if (!principal) return reply;
    const body = CancelPendingRunRequestV1Schema.safeParse(req.body);
    if (!body.success) return validationFail(reply, body.error);
    const { runId } = req.params as { runId: string };
    const out = coordinator.cancelRun(principal.principalId, runId);
    if (out.kind === 'CONFLICT' && launcher) {
      // Not pending/queued: it may be starting or running under the launcher, which persists CANCEL_REQUESTED before signalling.
      const c = await launcher.cancel(principal.principalId, runId);
      if (c === 'NOT_FOUND') return fail(reply, 404, 'NOT_FOUND');
      if (c === 'REQUESTED') {
        const st = coordinator.getStatus(principal.principalId, runId);
        return reply.code(202).header('cache-control', 'no-store').send(
          RunCancelAcceptedResponseV1Schema.parse({ schemaVersion: SCHEMA_VERSION_V1, runId, lifecycleState: 'CANCEL_REQUESTED', updatedAt: st?.updatedAt ?? new Date().toISOString() })
        );
      }
    }
    return sendDecision(reply, out, 'cancel');
  });
}
