import { randomUUID } from 'node:crypto';
import {
  PluginDriver,
  AuthorizedInvocation,
  CapabilityReport,
  CapabilityReportSchema,
  RunReceipt,
  RunReceiptSchema,
  NormalizedEvent,
  NormalizedEventV1Schema,
  CancelReceipt,
  CancelReceiptSchema,
  NormalizedResult,
  NormalizedResultSchema,
  RunId,
  createPluginId,
  createEventId,
  ContractError,
} from '@my-centcom/contracts';

/**
 * Deterministic fake plugin driver for M03 walking skeleton.
 * Implements the PluginDriver interface strictly from @my-centcom/contracts.
 * Invariant: Never executes shell, filesystem, or real coding agents.
 */
export class FakePluginDriver implements PluginDriver {
  public invocationCount = 0;
  private readonly runs = new Map<RunId, { invocation: AuthorizedInvocation; prompt: string }>();

  async probe(): Promise<CapabilityReport> {
    return CapabilityReportSchema.parse({
      pluginId: createPluginId('plugin.m03-fake'),
      installed: true,
      installedVersion: '0.2.0-fake',
      capabilities: {
        supportsSession: false,
        supportsApproval: false,
        supportsResume: false,
        supportsStreaming: true,
      },
      details: {
        driverType: 'FAKE_PLUGIN_DRIVER',
        securityTier: 'PATH_CHECKS_ONLY',
      },
    });
  }

  async invoke(request: AuthorizedInvocation): Promise<RunReceipt> {
    this.invocationCount++;
    const prompt = (request.params.prompt as string) ?? '';
    this.runs.set(request.runId, { invocation: request, prompt });

    return RunReceiptSchema.parse({
      runId: request.runId,
      pluginId: request.pluginId,
      operationId: request.operationId,
      startedAt: new Date().toISOString(),
      processId: 10001,
    });
  }

  async *observe(runId: RunId): AsyncIterable<NormalizedEvent> {
    const run = this.runs.get(runId);
    if (!run) {
      return;
    }

    const output = `FAKE_OK:${run.prompt}`;

    yield NormalizedEventV1Schema.parse({
      schemaVersion: 1,
      eventId: createEventId(`evt.${randomUUID()}`),
      runId,
      projectId: run.invocation.projectId,
      pluginId: run.invocation.pluginId,
      timestamp: new Date().toISOString(),
      eventKind: 'run_started',
      payload: {
        operationId: run.invocation.operationId,
      },
    });

    yield NormalizedEventV1Schema.parse({
      schemaVersion: 1,
      eventId: createEventId(`evt.${randomUUID()}`),
      runId,
      projectId: run.invocation.projectId,
      pluginId: run.invocation.pluginId,
      timestamp: new Date().toISOString(),
      eventKind: 'stdout_chunk',
      payload: {
        text: output,
      },
    });

    yield NormalizedEventV1Schema.parse({
      schemaVersion: 1,
      eventId: createEventId(`evt.${randomUUID()}`),
      runId,
      projectId: run.invocation.projectId,
      pluginId: run.invocation.pluginId,
      timestamp: new Date().toISOString(),
      eventKind: 'run_completed',
      payload: {
        exitCode: 0,
        output,
      },
    });
  }

  async cancel(runId: RunId, reason: string): Promise<CancelReceipt> {
    // The fake never runs a real process; only a run it actually knows can be reported terminated.
    const known = this.runs.has(runId);
    return CancelReceiptSchema.parse({
      runId,
      cancelledAt: new Date().toISOString(),
      acknowledged: known,
      processTerminated: known,
      reason,
    });
  }

  async collect(runId: RunId): Promise<NormalizedResult> {
    const run = this.runs.get(runId);
    if (!run) {
      // Never manufacture a successful result for a run this driver did not start.
      throw new ContractError({
        errorCode: 'NATIVE_CLI_FAILURE',
        message: 'Fake driver has no record of the requested run',
        correlationId: String(runId),
        runId,
      });
    }

    return NormalizedResultSchema.parse({
      runId,
      exitCode: 0,
      durationMs: 15,
      outputSummary: `FAKE_OK:${run.prompt}`,
      completedAt: new Date().toISOString(),
    });
  }
}
