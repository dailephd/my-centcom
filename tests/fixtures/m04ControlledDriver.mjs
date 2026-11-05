import {
  RunReceiptSchema,
  NormalizedEventV1Schema,
  NormalizedResultSchema,
  CancelReceiptSchema,
  CapabilityReportSchema,
  createPluginId,
  createEventId,
} from '@my-centcom/contracts';

/**
 * Test-only controlled PluginDriver (M04).
 * Each of invoke / observe / collect / cancel can be paused independently with a deferred gate
 * and can be scripted to fail, so coordinator race and failure paths are exercised deterministically.
 * It never spawns a process, touches the filesystem, or contacts a network.
 */
export function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const PHASES = ['invoke', 'observe', 'collect', 'cancel'];

export class ControlledDriver {
  constructor() {
    this.invokeCount = 0;
    this.observeCount = 0;
    this.collectCount = 0;
    this.cancelCount = 0;
    this.invocations = [];
    this.gates = new Map();
    this.entries = new Map(PHASES.map((p) => [p, deferred()]));
    this.script = {
      invokeError: undefined,
      observeError: undefined,
      collectError: undefined,
      cancelError: undefined,
      exitCode: 0,
      foreignEventRunId: undefined,
      foreignResultRunId: undefined,
      cancel: { acknowledged: true, processTerminated: true },
    };
    this.runs = new Map();
  }

  /** Pause a phase until release(phase) is called. Must be called before the phase is entered. */
  hold(phase) {
    this.gates.set(phase, deferred());
  }

  release(phase) {
    this.gates.get(phase)?.resolve();
  }

  /** Resolves once the phase has been entered at least once. */
  entered(phase) {
    return this.entries.get(phase).promise;
  }

  async #enter(phase) {
    this.entries.get(phase).resolve();
    const gate = this.gates.get(phase);
    if (gate) {
      await gate.promise;
    }
  }

  async probe() {
    return CapabilityReportSchema.parse({
      pluginId: createPluginId('plugin.m03-fake'),
      installed: true,
      installedVersion: '0.2.0-controlled',
      capabilities: {
        supportsSession: false,
        supportsApproval: false,
        supportsResume: false,
        supportsStreaming: true,
      },
    });
  }

  async invoke(request) {
    this.invokeCount++;
    this.invocations.push(request);
    this.runs.set(request.runId, request);
    await this.#enter('invoke');
    if (this.script.invokeError) {
      throw this.script.invokeError;
    }
    return RunReceiptSchema.parse({
      runId: request.runId,
      pluginId: request.pluginId,
      operationId: request.operationId,
      startedAt: new Date().toISOString(),
      processId: 20001,
    });
  }

  async *observe(runId) {
    this.observeCount++;
    await this.#enter('observe');
    if (this.script.observeError) {
      throw this.script.observeError;
    }
    const run = this.runs.get(runId);
    if (!run) {
      return;
    }
    const eventRunId = this.script.foreignEventRunId ?? runId;
    const base = {
      schemaVersion: 1,
      runId: eventRunId,
      projectId: run.projectId,
      pluginId: run.pluginId,
      timestamp: new Date().toISOString(),
    };
    yield NormalizedEventV1Schema.parse({
      ...base,
      eventId: createEventId(`evt.ctl-${this.observeCount}-a`),
      eventKind: 'run_started',
      payload: {},
    });
    yield NormalizedEventV1Schema.parse({
      ...base,
      eventId: createEventId(`evt.ctl-${this.observeCount}-b`),
      eventKind: 'run_completed',
      payload: { exitCode: this.script.exitCode },
    });
  }

  async collect(runId) {
    this.collectCount++;
    await this.#enter('collect');
    if (this.script.collectError) {
      throw this.script.collectError;
    }
    const run = this.runs.get(runId);
    return NormalizedResultSchema.parse({
      runId: this.script.foreignResultRunId ?? runId,
      exitCode: this.script.exitCode,
      durationMs: 5,
      outputSummary: `CTL:${run?.params?.prompt ?? ''}`,
      completedAt: new Date().toISOString(),
    });
  }

  async cancel(runId, reason) {
    this.cancelCount++;
    await this.#enter('cancel');
    if (this.script.cancelError) {
      throw this.script.cancelError;
    }
    return CancelReceiptSchema.parse({
      runId,
      cancelledAt: new Date().toISOString(),
      acknowledged: this.script.cancel.acknowledged,
      processTerminated: this.script.cancel.processTerminated,
      reason,
    });
  }
}
