import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { createHash } from 'node:crypto';
import type { DiagnosticLog } from '../../storage/diagnosticLog.js';
import type { ZodError } from 'zod';
import {
  BootstrapSessionRequestV1Schema, BootstrapSessionResponseV1Schema, CaptureRunRequestV1Schema, CaptureRunResponseV1Schema, CaptureStoreRequestV1Schema,
  CaptureStoreResponseV1Schema, ReturnRebindRequestV1Schema, ReturnReceiptRequestV1Schema, RunStatusResponseV1Schema, RunWaitRequestV1Schema, SCHEMA_VERSION_V1,
  WorkflowCurrentResponseV1Schema, WorkflowDismissRequestV1Schema, WorkflowPreferenceRequestV1Schema, WorkflowReadRequestV1Schema,
  CodingReadRequestV1Schema, CodingActionRequestV1Schema, CodingCaptureRunRequestV1Schema, TrustedCliConsentRequestSchema, ReviewedPatchRequestV1Schema, ReviewedCommitRequestSchema, ActivityRequestSchema, ActivityResponseSchema,
} from '@my-centcom/contracts';
import { z } from 'zod';
import type { AuthenticatedPrincipal, PairedAuthority } from '../../projects/pairedAuthority.js';
import type { DurableIntentCoordinator } from '../../runs/durableIntentCoordinator.js';
import { WorkflowRefusal, type WorkflowService } from '../../runs/workflowService.js';
import type { CodingWorkflowService } from '../../runs/codingWorkflowService.js';
import type { SqliteLedger } from '../../storage/sqliteLedger.js';
import { CodingAuthority } from '../../projects/codingAuthority.js';
import { isTrustedProposalRun } from '../../projects/trustedCliConsent.js';
import type { QueuedRunLauncher } from './secureRoutes.js';

/**
 * C02 routes for SW-062 (registered by registerSecureRoutes, so they share its hooks: correlation ids, one summary log line, error mapping, body limit).
 *
 *  Browser-facing (exact extension Origin + bearer, exactly like every B02 route):
 *    POST /v1/captures                     store the user-gesture capture (encrypted, TTL)        POST /v1/captures/:captureId/run   idempotent capture -> run
 *    POST /v1/workflow/current             resume snapshot (the worker is stateless)               POST /v1/workflow/preference      default operation
 *    POST /v1/workflow/dismiss             start over                                              POST /v1/runs/:runId/wait          bounded long-poll push
 *    POST /v1/returns/:returnId/receipt    return state machine                                    POST /v1/returns/:returnId/rebind  explicit new target
 *  Native-host-facing (NO Origin and no browser fetch metadata at all; the installation secret is the proof; no CORS answer is ever produced):
 *    POST /v1/bootstrap/session            short-lived bearer for the installation's principal
 *    POST /v1/bootstrap/pending|confirm    local risk confirmation used by the setup CLI (`centcom confirm`)
 */

export interface WorkflowRouteHelpers {
  authenticate(req: FastifyRequest, reply: FastifyReply): AuthenticatedPrincipal | undefined;
  fail(reply: FastifyReply, status: number, code: string, extra?: { detail?: Record<string, unknown> }): FastifyReply;
  validationFail(reply: FastifyReply, err: ZodError): FastifyReply;
  note(req: FastifyRequest, level: 'DEBUG' | 'INFO' | 'WARN' | 'ERROR', component: 'AUTH' | 'RUN' | 'SNAPSHOT' | 'DAEMON', operation: string, event: string, outcome: 'OK' | 'FAILED' | 'DENIED' | 'REFUSED', meta?: Record<string, unknown>): void;
}

export const WORKFLOW_BROWSER_PATHS = [
  '/v1/runs/:runId/activity',
  '/v1/coding/:runId/status', '/v1/coding/:runId/proposal', '/v1/coding/:runId/action', '/v1/coding/:runId/reviewed-patch', '/v1/coding/:runId/commit-review', '/v1/coding/:runId/reviewed-commit',
  '/v1/coding/trusted-consent',
  '/v1/captures/:captureId/coding',
  '/v1/captures', '/v1/captures/:captureId/run', '/v1/workflow/current', '/v1/workflow/preference', '/v1/workflow/dismiss', '/v1/runs/:runId/wait',
  '/v1/returns/:returnId/receipt', '/v1/returns/:returnId/rebind',
] as const;

const REFUSAL_STATUS: Record<string, number> = {
  CAPTURE_NOT_FOUND: 404, NOT_FOUND: 404, CAPTURE_EXPIRED: 409, CAPTURE_CONFLICT: 409, CAPTURE_INVALID: 400, GRANT_DENIED: 403, RETURN_NOT_AVAILABLE: 409,
  RETURN_CHANGED: 409, ALREADY_INSERTED: 409, STATE_CONFLICT: 409, SEAL_FAILED: 500, RUN_NOT_RUNNABLE: 409,
};

const AdminRequestSchema = z.strictObject({ schemaVersion: z.literal(1), installationId: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/), secret: z.string().regex(/^[A-Za-z0-9_-]{32,128}$/), runId: z.string().regex(/^run\.[a-f0-9]{32}$/).optional() });

/** A native host is a plain local process: a browser always adds Origin and/or Sec-Fetch-* to a POST, a web page cannot remove them. */
const isNonBrowserRequest = (req: FastifyRequest): boolean =>
  req.headers.origin === undefined && req.headers['sec-fetch-mode'] === undefined && req.headers['sec-fetch-site'] === undefined && req.headers['sec-fetch-dest'] === undefined;

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export function registerWorkflowRoutes(app: FastifyInstance, deps: {
  diag?: DiagnosticLog;
  ledger: SqliteLedger; codingWorkflow?: () => Promise<CodingWorkflowService>;
  authority: PairedAuthority; coordinator: DurableIntentCoordinator; workflow?: WorkflowService; launcher?: QueuedRunLauncher; h: WorkflowRouteHelpers;
}): void {
  const { authority, coordinator, workflow, launcher, h } = deps;
  if (deps.codingWorkflow) {
    for(const action of ['commit-review','reviewed-commit'] as const)app.post(`/v1/coding/:runId/${action}`,async(req,reply)=>{
      const p=h.authenticate(req,reply);if(!p)return reply;const body=ReviewedCommitRequestSchema.safeParse(req.body);if(!body.success)return h.validationFail(reply,body.error);
      const row=deps.ledger.getCodingProposal(body.data.proposalId);if(!row||row.runId!==(req.params as {runId:string}).runId||row.principalId!==p.principalId)return h.fail(reply,404,'NOT_FOUND');
      const service=await deps.codingWorkflow!();try{const identity={...body.data,principalId:p.principalId,origin:p.origin};const result=action==='commit-review'?service.commitReview(p.principalId,p.origin,row.proposalId,body.data.message):service.reviewedCommit(identity);return reply.header('cache-control','no-store').send({schemaVersion:1,result});}catch{return h.fail(reply,409,'STATE_CONFLICT');}
    });
    app.post('/v1/coding/trusted-consent', async (req, reply) => {
      const p = h.authenticate(req, reply); if (!p) return reply;
      const body = TrustedCliConsentRequestSchema.safeParse(req.body); if (!body.success) return h.validationFail(reply, body.error);
      const i = body.data;
      if (!authority.authorize(p.principalId, i.projectId, i.pluginId, i.operationId)) return h.fail(reply, 403, 'GRANT_DENIED');
      const consent = (await deps.codingWorkflow!()).trustedCliConsent;
      if (!consent) return h.fail(reply, 403, 'TRUSTED_CLI_UNAVAILABLE');
      try {
        const target = { principalId: p.principalId, origin: p.origin, projectId: i.projectId, pluginId: i.pluginId, operationId: i.operationId };
        const state = i.action === 'status' ? consent.status(target) : consent.decide(target, i.action, i.challenge, i.warningVersion);
        return reply.header('cache-control', 'no-store').send({ schemaVersion: 1, ...state });
      } catch { return h.fail(reply, 403, 'TRUSTED_CLI_CONSENT_MISMATCH'); }
    });
    const request = CodingReadRequestV1Schema;
    for (const action of ['status', 'proposal'] as const) app.post(`/v1/coding/:runId/${action}`, async (req, reply) => {
      const p = h.authenticate(req, reply); if (!p) return reply;
      const body = request.safeParse(req.body); if (!body.success) return h.validationFail(reply, body.error);
      const { runId } = req.params as { runId: string };
      const run = coordinator.getStatus(p.principalId, runId); if (!run) return h.fail(reply, 404, 'NOT_FOUND');
      const service = await deps.codingWorkflow!();
      const detail = deps.ledger.getRunDetailForPrincipal(p.principalId, runId)!;
      const coding = deps.ledger.findCodingGrants(p.principalId, detail.projectId, runId, 'PROPOSE').length > 0;
      const proposals = deps.ledger.findCodingProposalsByRun(runId).map((row) => ({ ...service.describeForApproval(p.principalId, row.proposalId), reviewedPatch: service.reviewedPatchView(p.principalId, p.origin, row.proposalId), actions: deps.ledger.readCodingActions(row.proposalId), result: service.copyCommittedResult(p.principalId, row.proposalId) ?? service.copyAppliedResult(p.principalId, row.proposalId) ?? service.copyResult(p.principalId, row.proposalId) ?? null, proposalResult: service.copyProposal(p.principalId, row.proposalId) ?? null }));
      return reply.header('cache-control', 'no-store').send({ schemaVersion: 1, runId, lifecycleState: run.lifecycleState, coding, proposals });
    });
    const effectRequest = CodingActionRequestV1Schema;
    app.post('/v1/coding/:runId/reviewed-patch', async (req, reply) => {
      const p = h.authenticate(req, reply); if (!p) return reply;
      const body = ReviewedPatchRequestV1Schema.safeParse(req.body); if (!body.success) return h.validationFail(reply, body.error);
      const { runId } = req.params as { runId: string };
      if (!coordinator.getStatus(p.principalId, runId)) return h.fail(reply, 404, 'NOT_FOUND');
      const row = deps.ledger.getCodingProposal(body.data.proposalId);
      if (!row || row.runId !== runId || row.principalId !== p.principalId) return h.fail(reply, 404, 'NOT_FOUND');
      const service = await deps.codingWorkflow!();
      try { const result = service.reviewedApply({ ...body.data, principalId: p.principalId, origin: p.origin });
        return reply.header('cache-control', 'no-store').send({ schemaVersion: 1, result });
      } catch { h.note(req, 'ERROR', 'RUN', 'coding.reviewed-patch', 'CODING_ACTION_UNCERTAIN', 'FAILED', { runId }); return h.fail(reply, 409, 'STATE_CONFLICT'); }
    });
    app.post('/v1/coding/:runId/action', async (req, reply) => {
      const p = h.authenticate(req, reply); if (!p) return reply;
      const body = effectRequest.safeParse(req.body); if (!body.success) return h.validationFail(reply, body.error);
      const { runId } = req.params as { runId: string }; const i = body.data;
      if (!coordinator.getStatus(p.principalId, runId)) return h.fail(reply, 404, 'NOT_FOUND');
      const service = await deps.codingWorkflow!(); const view = service.describeForApproval(p.principalId, i.proposalId);
      if (!view || view.runId !== runId) return h.fail(reply, 404, 'NOT_FOUND');
      const run = deps.ledger.getRunDetailForPrincipal(p.principalId, runId)!;
      if (isTrustedProposalRun(deps.ledger, runId) && !['proposal', 'reject'].includes(i.action)) return h.fail(reply, 403, 'PROPOSAL_ONLY_MODE');
      if (!authority.authorize(p.principalId, run.projectId, run.pluginId, run.operationId)) return h.fail(reply, 403, 'GRANT_DENIED');
      if (view.digest !== i.digest) return h.fail(reply, 409, 'STATE_CONFLICT');
      const oldAction = deps.ledger.readCodingActions(i.proposalId).find((a) => a.action === i.action);
      if (!oldAction && !service.actionReady(p.principalId, i.proposalId, i.action)) return h.fail(reply, 409, 'STATE_CONFLICT');
      const reservation = deps.ledger.reserveCodingAction(i.proposalId, i.action, i.digest, new Date().toISOString());
      if (reservation !== 'NEW') {
        const previous = deps.ledger.readCodingActions(i.proposalId).find((a) => a.action === i.action);
        if (reservation === 'CONFLICT' || previous?.result == null) return h.fail(reply, 409, 'STATE_CONFLICT');
        return reply.header('cache-control', 'no-store').send({ schemaVersion: 1, duplicate: true, result: previous.result });
      }
      const identity = { principalId: p.principalId, proposalId: i.proposalId };
      let result: unknown;
      try {
        if (i.action === 'apply') { const a = service.approve({ ...identity, shownDigest: i.digest }); result = a.ok ? service.apply(identity) : a; }
        else if (i.action === 'reject') result = service.reject(p.principalId, i.proposalId);
        else if (i.action === 'proposal') result = service.finalizeProposal({ ...identity, shownDigest: i.digest });
        else if (i.action === 'test') { const a = service.authorizeTest({ ...identity, profileId: 'node-test-v1' }); result = a.ok ? await service.test({ ...identity, profileId: 'node-test-v1', expectedMinTests: 1 }) : a; }
        else if (i.action === 'git') { const a = service.authorizeGitRead(identity); result = a.ok ? service.verify(identity) : a; }
        else if (i.action === 'commit') { const a = service.authorizeCommit(identity); result = a.ok ? service.commit(identity) : a; }
        else result = service.finalize(identity);
        deps.ledger.finishCodingAction(i.proposalId, i.action, result);
      } catch {
        h.note(req, 'ERROR', 'RUN', 'coding.' + i.action, 'CODING_ACTION_UNCERTAIN', 'FAILED', { runId });
        return h.fail(reply, 409, 'STATE_CONFLICT');
      }
      return reply.header('cache-control', 'no-store').send({ schemaVersion: 1, duplicate: false, result });
    });
  }
  const noStore = (reply: FastifyReply) => reply.header('cache-control', 'no-store');
  const refusal = (reply: FastifyReply, req: FastifyRequest, e: unknown, op: string) => {
    if (e instanceof WorkflowRefusal) {
      h.note(req, e.code === 'GRANT_DENIED' ? 'WARN' : 'INFO', e.code === 'GRANT_DENIED' ? 'AUTH' : 'SNAPSHOT', op, e.code, e.code === 'GRANT_DENIED' ? 'DENIED' : 'REFUSED');
      return h.fail(reply, REFUSAL_STATUS[e.code] ?? 409, e.code === 'RUN_NOT_RUNNABLE' ? 'STATE_CONFLICT' : e.code);
    }
    throw e;
  };
  const launchOnce = (req: FastifyRequest, principalId: string, runId: string) => {
    if (!launcher) return;
    try { launcher.launch(principalId, runId); h.note(req, 'INFO', 'RUN', 'run.launch', 'RUN_LAUNCH_REQUESTED', 'OK', { runId }); } catch { h.note(req, 'ERROR', 'RUN', 'run.launch', 'RUN_LAUNCH_FAILED', 'FAILED', { runId }); }
  };

  // ---------------------------------------------------------------------------------------------------- native bootstrap (no browser can call these)
  app.post('/v1/bootstrap/session', async (req, reply) => {
    if (!isNonBrowserRequest(req)) return h.fail(reply, 403, 'ORIGIN_DENIED');
    const body = BootstrapSessionRequestV1Schema.safeParse(req.body);
    if (!body.success) return h.validationFail(reply, body.error);
    const r = authority.issueInstallationSession(body.data.installationId, body.data.secret, body.data.extensionOrigin);
    if (!r.ok) {
      h.note(req, 'WARN', 'AUTH', 'bootstrap.session', 'SESSION_REFUSED', 'DENIED', { internalReason: r.reason, installationId: body.data.installationId });
      return h.fail(reply, 403, 'SESSION_REFUSED', { detail: { internalReason: r.reason } });
    }
    h.note(req, 'INFO', 'AUTH', 'bootstrap.session', 'SESSION_ISSUED', 'OK', { installationId: body.data.installationId, principalId: r.principalId, expiresAt: r.expiresAt });
    return noStore(reply).code(200).send(BootstrapSessionResponseV1Schema.parse({ schemaVersion: SCHEMA_VERSION_V1, installationId: body.data.installationId, bearerToken: r.bearerToken, expiresAt: r.expiresAt }));
  });

  const adminPrincipal = (req: FastifyRequest, reply: FastifyReply): { principalId: string; runId?: string } | undefined => {
    if (!isNonBrowserRequest(req)) { h.fail(reply, 403, 'ORIGIN_DENIED'); return undefined; }
    const body = AdminRequestSchema.safeParse(req.body);
    if (!body.success) { h.validationFail(reply, body.error); return undefined; }
    const p = authority.verifyInstallationSecret(body.data.installationId, body.data.secret);
    if (!p) { h.note(req, 'WARN', 'AUTH', 'bootstrap.admin', 'ADMIN_DENIED', 'DENIED'); h.fail(reply, 403, 'SESSION_REFUSED'); return undefined; }
    return { principalId: p, ...(body.data.runId ? { runId: body.data.runId } : {}) };
  };

  app.post('/v1/bootstrap/pending', async (req, reply) => {
    const a = adminPrincipal(req, reply);
    if (!a) return reply;
    if (!workflow) return h.fail(reply, 404, 'NOT_FOUND');
    return noStore(reply).code(200).send({ schemaVersion: SCHEMA_VERSION_V1, pending: workflow.pendingConfirmations(a.principalId) });
  });

  app.post('/v1/bootstrap/confirm', async (req, reply) => {
    const a = adminPrincipal(req, reply);
    if (!a) return reply;
    if (!workflow || !a.runId) return h.fail(reply, 404, 'NOT_FOUND');
    try {
      const r = workflow.confirmLocally(a.principalId, a.runId);
      h.note(req, 'INFO', 'RUN', 'run.confirm', 'RUN_CONFIRMED_LOCALLY', 'OK', { runId: a.runId });
      if (r.launch) launchOnce(req, a.principalId, a.runId);
      return noStore(reply).code(200).send({ schemaVersion: SCHEMA_VERSION_V1, runId: a.runId, lifecycleState: r.lifecycleState });
    } catch (e) { return refusal(reply, req, e, 'run.confirm'); }
  });

  if (!workflow) return;

  app.post('/v1/captures/:captureId/coding', async (req, reply) => {
    const p = h.authenticate(req, reply); if (!p) return reply;
    if (!deps.codingWorkflow) return h.fail(reply, 404, 'NOT_FOUND');
    const body = CodingCaptureRunRequestV1Schema.safeParse(req.body); if (!body.success) return h.validationFail(reply, body.error);
    const { captureId } = req.params as { captureId: string };
    if (!/^cap\.[a-f0-9]{32}$/.test(captureId)) return h.fail(reply, 404, 'CAPTURE_NOT_FOUND');
    const service = await deps.codingWorkflow();
    const target = { principalId: p.principalId, origin: p.origin, projectId: body.data.projectId, pluginId: body.data.pluginId, operationId: body.data.operationId };
    const mode = body.data.executionMode ?? 'STRICT_ISOLATED';
    if (mode === 'TRUSTED_LOCAL_CLI_PROPOSAL_ONLY') {
      try { if (!service.trustedCliConsent?.status(target).enabled) return h.fail(reply, 403, 'TRUSTED_CLI_CONSENT_REQUIRED'); }
      catch { return h.fail(reply, 403, 'TRUSTED_CLI_CONSENT_REQUIRED'); }
    }
    try {
      const out = workflow.runCapture(p.principalId, captureId, body.data);
      if (mode === 'STRICT_ISOLATED' && isTrustedProposalRun(deps.ledger, out.runId)) return h.fail(reply, 409, 'STATE_CONFLICT');
      if (out.launch && !out.duplicate) {
        if (mode === 'TRUSTED_LOCAL_CLI_PROPOSAL_ONLY') service.trustedCliConsent!.bind(target, out.runId);
        const codingAuthority = new CodingAuthority({ ledger: deps.ledger });
        const grants = (['INSPECT', 'PROPOSE'] as const).map((operation) => codingAuthority.grant({ principalId: p.principalId, projectId: body.data.projectId, runId: out.runId, operation, lifetimeMs: 15 * 60_000 }));
        if (grants.some((g) => !g.ok)) { codingAuthority.revokeRun(out.runId); return h.fail(reply, 403, 'GRANT_DENIED'); }
        launchOnce(req, p.principalId, out.runId);
      }
      return noStore(reply).code(out.duplicate ? 200 : 202).send(CaptureRunResponseV1Schema.parse({ schemaVersion: 1, runId: out.runId, lifecycleState: out.lifecycleState, duplicate: out.duplicate, consent: out.consent, effectClass: out.effectClass }));
    } catch (e) { return refusal(reply, req, e, 'coding.start'); }
  });

  // ---------------------------------------------------------------------------------------------------- browser-facing workflow
  app.post('/v1/captures', async (req, reply) => {
    const p = h.authenticate(req, reply);
    if (!p) return reply;
    const body = CaptureStoreRequestV1Schema.safeParse(req.body);
    if (!body.success) return h.validationFail(reply, body.error);
    try {
      const out = workflow.storeCapture(p.principalId, body.data);
      h.note(req, 'INFO', 'SNAPSHOT', 'capture.store', out.duplicate ? 'CAPTURE_REUSED' : 'CAPTURE_STORED', 'OK', { captureId: out.captureId, bytes: out.bytes, sha256: out.sha256, fidelity: body.data.fidelity, lineEndingsNormalized: body.data.lineEndingsNormalized ?? 0 });
      return noStore(reply).code(out.duplicate ? 200 : 201).send(CaptureStoreResponseV1Schema.parse({ schemaVersion: SCHEMA_VERSION_V1, ...out }));
    } catch (e) { return refusal(reply, req, e, 'capture.store'); }
  });

  app.post('/v1/captures/:captureId/run', async (req, reply) => {
    const p = h.authenticate(req, reply);
    if (!p) return reply;
    const body = CaptureRunRequestV1Schema.safeParse(req.body);
    if (!body.success) return h.validationFail(reply, body.error);
    const { captureId } = req.params as { captureId: string };
    if (!/^cap\.[a-f0-9]{32}$/.test(captureId)) return h.fail(reply, 404, 'CAPTURE_NOT_FOUND');
    try {
      const out = workflow.runCapture(p.principalId, captureId, body.data);
      h.note(req, 'INFO', 'RUN', 'capture.run', out.duplicate ? 'RUN_PREPARE_DUPLICATE' : 'RUN_PREPARED', 'OK', { runId: out.runId, consent: out.consent, state: out.lifecycleState });
      if (out.launch) launchOnce(req, p.principalId, out.runId);
      return noStore(reply).code(out.duplicate ? 200 : 202).send(CaptureRunResponseV1Schema.parse({
        schemaVersion: SCHEMA_VERSION_V1, runId: out.runId, lifecycleState: out.lifecycleState, duplicate: out.duplicate, consent: out.consent, effectClass: out.effectClass,
      }));
    } catch (e) { return refusal(reply, req, e, 'capture.run'); }
  });

  app.post('/v1/workflow/current', async (req, reply) => {
    const p = h.authenticate(req, reply);
    if (!p) return reply;
    const body = WorkflowReadRequestV1Schema.safeParse(req.body);
    if (!body.success) return h.validationFail(reply, body.error);
    if (body.data.watchOnly) {
      const deadline=Date.now()+(body.data.timeoutMs ?? 0);
      for (;;) {
        if (!h.authenticate(req,reply)) return reply;
        const revision=workflow.revision(p.principalId);
        if (revision!==body.data.sinceRevision || Date.now()>=deadline || reply.raw.destroyed) {
          return noStore(reply).send({schemaVersion:1,revision,changed:revision!==body.data.sinceRevision,observedAt:new Date().toISOString(),daemonVersion:'0.3.0-sw097-r1'});
        }
        await sleep(120);
      }
    }
    const current=workflow.current(p.principalId);
    return noStore(reply).code(200).send(WorkflowCurrentResponseV1Schema.parse({...current,revision:workflow.revision(p.principalId,current),observedAt:new Date().toISOString(),daemonVersion:'0.3.0-sw097-r1'}));
  });

  app.post('/v1/workflow/preference', async (req, reply) => {
    const p = h.authenticate(req, reply);
    if (!p) return reply;
    const body = WorkflowPreferenceRequestV1Schema.safeParse(req.body);
    if (!body.success) return h.validationFail(reply, body.error);
    if (!workflow.setPreference(p.principalId, body.data)) return h.fail(reply, 403, 'GRANT_DENIED');
    return noStore(reply).code(200).send({ schemaVersion: SCHEMA_VERSION_V1, ok: true });
  });

  app.post('/v1/workflow/dismiss', async (req, reply) => {
    const p = h.authenticate(req, reply);
    if (!p) return reply;
    const body = WorkflowDismissRequestV1Schema.safeParse(req.body);
    if (!body.success) return h.validationFail(reply, body.error);
    return noStore(reply).code(200).send({ schemaVersion: SCHEMA_VERSION_V1, dismissed: workflow.dismiss(p.principalId, body.data.captureId) });
  });

  // SW-097: existing authenticated bounded long-poll transport; durable source cursors survive
  // daemon/worker restart. Never reads another principal's run. No generic log endpoint.
  app.post('/v1/runs/:runId/activity', async (req, reply) => {
    const p = h.authenticate(req, reply); if (!p) return reply;
    const body = ActivityRequestSchema.safeParse(req.body);
    if (!body.success) return h.validationFail(reply, body.error);
    const { runId } = req.params as {runId:string};
    const deadline = Date.now() + body.data.timeoutMs;
    const daemonEvents = (deps.diag?.lifecycleHistory() ?? []).map(e => ({id:`D:${createHash('sha256').update(`${e.ts}:${e.event}`).digest('hex').slice(0,16)}`,ts:e.ts,component:'C02' as const,severity:'INFO' as const,status:'OBSERVED' as const,kind:e.event,summary:e.event,runId}));
    try {
      for (;;) {
        // Re-authenticate while waiting so revocation/expiry also stops an outstanding subscription.
        if (!h.authenticate(req, reply)) return reply;
        const out = workflow.activity(p.principalId, runId, body.data.cursor);
        if (out.cursor !== body.data.cursor || Date.now() >= deadline || reply.raw.destroyed) {
          const response = {...out,events:[...daemonEvents,...out.events].sort((a,b)=>a.ts.localeCompare(b.ts)).slice(-80)};
          // UTF-8, rather than character count: multibyte process text must also fit the worker's transport ceiling.
          while (Buffer.byteLength(JSON.stringify(response),'utf8') > 48000 && response.events.length) { response.events.shift(); response.truncated=true; }
          return noStore(reply).send(ActivityResponseSchema.parse(response));
        }
        await sleep(120);
      }
    } catch(e) { return refusal(reply, req, e, 'run.activity'); }
  });

  // Bounded long-poll: answers as soon as the run's updatedAt differs from the caller's, the run is terminal, or the timeout passes. Read-only.
  app.post('/v1/runs/:runId/wait', async (req, reply) => {
    const p = h.authenticate(req, reply);
    if (!p) return reply;
    const body = RunWaitRequestV1Schema.safeParse(req.body);
    if (!body.success) return h.validationFail(reply, body.error);
    const { runId } = req.params as { runId: string };
    const deadline = Date.now() + body.data.timeoutMs;
    for (;;) {
      const run = coordinator.getStatus(p.principalId, runId);
      if (!run) return h.fail(reply, 404, 'NOT_FOUND');
      if (run.updatedAt !== body.data.sinceUpdatedAt || workflow.isTerminal(run.lifecycleState) || Date.now() >= deadline || reply.raw.destroyed) {
        return noStore(reply).code(200).send(RunStatusResponseV1Schema.parse({ schemaVersion: SCHEMA_VERSION_V1, runId: run.runId, lifecycleState: run.lifecycleState, createdAt: run.createdAt, updatedAt: run.updatedAt }));
      }
      await sleep(120);
    }
  });

  app.post('/v1/returns/:returnId/receipt', async (req, reply) => {
    const p = h.authenticate(req, reply);
    if (!p) return reply;
    const body = ReturnReceiptRequestV1Schema.safeParse(req.body);
    if (!body.success) return h.validationFail(reply, body.error);
    const { returnId } = req.params as { returnId: string };
    try {
      const state = workflow.recordReceipt(p.principalId, returnId, body.data);
      h.note(req, 'INFO', 'SNAPSHOT', 'return.receipt', `RETURN_${state}`, 'OK', { returnId, ...(body.data.code ? { failure: body.data.code } : {}) });
      return noStore(reply).code(200).send({ schemaVersion: SCHEMA_VERSION_V1, returnId, state });
    } catch (e) { return refusal(reply, req, e, 'return.receipt'); }
  });

  app.post('/v1/returns/:returnId/rebind', async (req, reply) => {
    const p = h.authenticate(req, reply);
    if (!p) return reply;
    const body = ReturnRebindRequestV1Schema.safeParse(req.body);
    if (!body.success) return h.validationFail(reply, body.error);
    const { returnId } = req.params as { returnId: string };
    try {
      const seq = workflow.rebind(p.principalId, returnId, body.data.sha256, body.data.binding);
      h.note(req, 'INFO', 'SNAPSHOT', 'return.rebind', 'RETURN_REBOUND', 'OK', { returnId, target: seq });
      return noStore(reply).code(200).send({ schemaVersion: SCHEMA_VERSION_V1, returnId, state: 'RETURN_READY', target: seq });
    } catch (e) { return refusal(reply, req, e, 'return.rebind'); }
  });
}
