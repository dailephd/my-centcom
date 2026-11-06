import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  SCHEMA_VERSION_V1,
  createProjectId,
  createPluginId,
  createOperationId,
  createAuthorizationGrantId,
  createBrowserRequestId,
  createIdempotencyKey,
  createRunId,
  createEventId,
  createArtifactId,
  createShipmentId,
  EffectClassSchema,
  ExecutablePolicyV1Schema,
  OutputBoundsV1Schema,
  ContractErrorV1Schema,
  ContractError,
  PluginManifestV1Schema,
  OperationRequestV1Schema,
  AuthorizedInvocationSchema,
  isAuthorizedInvocation,
  NormalizedEventV1Schema,
  BrowserRequestV1Schema,
  BrowserResponseV1Schema,
  ReturnCargoV1Schema,
  ArtifactRecordV1Schema,
  ShipmentSelectionV1Schema,
  verifyShipmentProvenance,
  ContractErrorCodeSchema,
  ProjectGrantV1Schema,
  SecurityPrincipalV1Schema,
  GitWorkingTreeStateV1Schema,
  McpToolInvocationRequestV1Schema,
  ComposerInsertionV1Schema,
  type AgentDriver,
} from '../dist/index.js';

describe('Contracts Schema Validation Suite', () => {
  it('1. Valid payloads parse successfully', () => {
    const validManifest = {
      schemaVersion: SCHEMA_VERSION_V1,
      id: createPluginId('plugin.codex'),
      kind: 'agent' as const,
      name: 'Codex CLI Driver',
      version: '0.166.0',
      description: 'OpenAI Codex non-interactive agent runner',
      state: 'verified' as const,
      operations: {
        [createOperationId('exec')]: {
          id: createOperationId('exec'),
          name: 'Execute task',
          description: 'Executes turn in project',
          effectClass: 'write_project' as const,
          inputSchema: { prompt: 'string' },
          executablePolicy: {
            executable: 'node.exe',
            args: ['codex.js', 'exec', '--json'],
            allowShell: false as const,
            windowsHide: true as const,
            stdio: ['ignore', 'pipe', 'pipe'] as const,
          },
          timeoutMs: 120000,
          outputBounds: { maxOutputBytes: 10485760 },
          projectCwdRequired: true,
        },
      },
    };

    const parsed = PluginManifestV1Schema.parse(validManifest);
    assert.equal(parsed.id, 'plugin.codex');
    assert.equal(parsed.kind, 'agent');
    assert.equal(parsed.operations['exec'].effectClass, 'write_project');
  });

  it('2. Unknown or unsupported schema versions fail', () => {
    const invalidVersionPayload = {
      schemaVersion: 2, // Unsupported version
      requestId: createBrowserRequestId('req-123'),
      action: 'DISPATCH_PROMPT' as const,
      projectId: createProjectId('proj-alpha'),
      payload: { prompt: 'echo test' },
      conversationId: 'conv-xyz',
      timestamp: new Date().toISOString(),
    };

    assert.throws(
      () => BrowserRequestV1Schema.parse(invalidVersionPayload),
      (err: Error) => err.message.includes('Expected 1') || err.message.includes('schemaVersion')
    );
  });

  it('3. Missing identity fields fail', () => {
    const missingIdentityPayload = {
      schemaVersion: SCHEMA_VERSION_V1,
      // Missing requestId
      action: 'DISPATCH_PROMPT' as const,
      projectId: createProjectId('proj-alpha'),
      payload: {},
      conversationId: 'conv-xyz',
      timestamp: new Date().toISOString(),
    };

    assert.throws(() => BrowserRequestV1Schema.parse(missingIdentityPayload));
  });

  it('4. Invalid effect classifications fail', () => {
    assert.throws(() => EffectClassSchema.parse('arbitrary_execution'));
    assert.throws(() => EffectClassSchema.parse('unbounded_root'));
    assert.equal(EffectClassSchema.parse('read'), 'read');
    assert.equal(EffectClassSchema.parse('write_project'), 'write_project');
    assert.equal(EffectClassSchema.parse('external_network'), 'external_network');
    assert.equal(EffectClassSchema.parse('destructive'), 'destructive');
  });

  it('5. Invalid plugin manifests fail (e.g. shell allowed)', () => {
    const invalidShellPolicy = {
      schemaVersion: SCHEMA_VERSION_V1,
      id: createPluginId('plugin.bad'),
      kind: 'command' as const,
      name: 'Bad Plugin',
      version: '1.0.0',
      description: 'Attempts shell execution',
      state: 'registered' as const,
      operations: {
        [createOperationId('sh')]: {
          id: createOperationId('sh'),
          name: 'Shell',
          description: 'Forbidden shell passthrough',
          effectClass: 'destructive' as const,
          inputSchema: {},
          executablePolicy: {
            executable: 'cmd.exe',
            args: ['/c'],
            allowShell: true, // INVARIANT VIOLATION: allowShell must be false
            windowsHide: true as const,
            stdio: ['ignore', 'pipe', 'pipe'] as const,
          },
          timeoutMs: 10000,
          outputBounds: { maxOutputBytes: 1024 },
          projectCwdRequired: true,
        },
      },
    };

    assert.throws(() => PluginManifestV1Schema.parse(invalidShellPolicy));
  });

  it('6. Unauthorized operation representations cannot be mistaken for approved invocations', () => {
    const unapprovedRequest = {
      schemaVersion: SCHEMA_VERSION_V1,
      requestId: createBrowserRequestId('req-456'),
      projectId: createProjectId('proj-alpha'),
      pluginId: createPluginId('plugin.codex'),
      operationId: createOperationId('exec'),
      idempotencyKey: createIdempotencyKey('idem-001'),
      params: { prompt: 'do task' },
      requestedAt: new Date().toISOString(),
      requiresUserApproval: true,
    };

    // Validates as OperationRequestV1
    const request = OperationRequestV1Schema.parse(unapprovedRequest);
    assert.ok(request);

    // INVARIANT: An unapproved request MUST NOT parse as an AuthorizedInvocation
    assert.equal(isAuthorizedInvocation(unapprovedRequest), false);
    assert.throws(() => AuthorizedInvocationSchema.parse(unapprovedRequest));

    // AuthorizedInvocation requires AuthorizationGrantId and RunId
    const approvedInvocation = {
      schemaVersion: SCHEMA_VERSION_V1,
      runId: createRunId('run-789'),
      projectId: createProjectId('proj-alpha'),
      pluginId: createPluginId('plugin.codex'),
      operationId: createOperationId('exec'),
      authorizationGrantId: createAuthorizationGrantId('grant-999'),
      idempotencyKey: createIdempotencyKey('idem-001'),
      params: { prompt: 'do task' },
      workingDirectory: 'C:\\workspace\\my-centcom',
      securityTier: 'PATH_CHECKS_ONLY' as const,
      timeoutMs: 60000,
      createdAt: new Date().toISOString(),
    };

    assert.equal(isAuthorizedInvocation(approvedInvocation), true);
    const parsedInvocation = AuthorizedInvocationSchema.parse(approvedInvocation);
    assert.equal(parsedInvocation.authorizationGrantId, 'grant-999');
  });

  it('7. Malformed normalized event records fail', () => {
    const malformedEvent = {
      schemaVersion: SCHEMA_VERSION_V1,
      eventId: createEventId('evt-001'),
      // Missing runId
      projectId: createProjectId('proj-alpha'),
      pluginId: createPluginId('plugin.codex'),
      timestamp: new Date().toISOString(),
      eventKind: 'stdout_chunk' as const,
      payload: { text: 'hello' },
    };

    assert.throws(() => NormalizedEventV1Schema.parse(malformedEvent));
  });

  it('10. Artifact selection distinguishes current source paths from immutable snapshots', () => {
    const artifactId = createArtifactId('art-001');
    const expectedSha256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

    const artifactRecord = ArtifactRecordV1Schema.parse({
      schemaVersion: SCHEMA_VERSION_V1,
      artifactId,
      runId: createRunId('run-101'),
      projectId: createProjectId('proj-alpha'),
      mutableSourcePath: 'src/output.txt',
      immutableSnapshotSha256: expectedSha256,
      contentSnapshot: '',
      sizeBytes: 0,
      evidenceSource: 'report_file' as const,
      snapshotObservedAt: new Date().toISOString(),
      mimeType: 'text/plain',
    });

    const validShipment = ShipmentSelectionV1Schema.parse({
      schemaVersion: SCHEMA_VERSION_V1,
      shipmentId: createShipmentId('ship-001'),
      runId: createRunId('run-101'),
      selectedItems: [
        {
          artifactId,
          sha256: expectedSha256,
          sourcePathAtSnapshot: 'src/output.txt',
        },
      ],
      markdownPresentation: '# Test Result\nArtifact verified.',
      selectedAt: new Date().toISOString(),
      selectionApprovedByUser: true,
    });

    const store = new Map([[artifactId, artifactRecord]]);
    assert.equal(verifyShipmentProvenance(validShipment, store), true);

    // Mismatched hash fails provenance verification
    const tamperedShipment = {
      ...validShipment,
      selectedItems: [
        {
          artifactId,
          sha256: 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
          sourcePathAtSnapshot: 'src/output.txt',
        },
      ],
    };

    assert.throws(
      () => verifyShipmentProvenance(tamperedShipment, store),
      (err: Error) => err.message.includes('SHA-256 digest mismatch')
    );
  });

  it('11. Error contracts preserve correlation identity', () => {
    const error = new ContractError({
      errorCode: 'UNAUTHORIZED_PROJECT_OR_OPERATION',
      message: 'Access to project proj-omega is forbidden',
      correlationId: 'corr-req-777',
      projectId: 'proj-omega',
      details: { attemptedAction: 'write_project' },
    });

    const json = error.toJSON();
    assert.equal(json.errorCode, 'UNAUTHORIZED_PROJECT_OR_OPERATION');
    assert.equal(json.correlationId, 'corr-req-777');
    assert.equal(json.projectId, 'proj-omega');
    assert.equal(json.schemaVersion, 1);
  });

  it('13. Duplicate request identity and idempotency conflicts are distinguishable', () => {
    assert.equal(ContractErrorCodeSchema.parse('DUPLICATE_REQUEST'), 'DUPLICATE_REQUEST');
    assert.equal(ContractErrorCodeSchema.parse('IDEMPOTENCY_CONFLICT'), 'IDEMPOTENCY_CONFLICT');
    assert.equal(ContractErrorCodeSchema.parse('WORKTREE_BUSY'), 'WORKTREE_BUSY');

    // Invariant: DUPLICATE_REQUEST is not identical to IDEMPOTENCY_CONFLICT
    assert.notEqual('DUPLICATE_REQUEST', 'IDEMPOTENCY_CONFLICT');
  });

  it('13b. CANCELLED is a distinct error code and preserves all existing codes', () => {
    assert.equal(ContractErrorCodeSchema.parse('CANCELLED'), 'CANCELLED');
    assert.notEqual('CANCELLED', 'NATIVE_CLI_FAILURE');
    for (const code of [
      'UNSUPPORTED_PROTOCOL_VERSION', 'INVALID_PAYLOAD', 'MISSING_OR_INVALID_AUTHORIZATION',
      'UNAUTHORIZED_PROJECT_OR_OPERATION', 'STALE_REQUEST_OR_SELECTION', 'OFFLINE_OR_UNAVAILABLE_SERVICE',
      'DUPLICATE_OR_CONFLICTING_INVOCATION', 'DUPLICATE_REQUEST', 'IDEMPOTENCY_CONFLICT', 'WORKTREE_BUSY',
      'TIMEOUT', 'NATIVE_CLI_FAILURE', 'UNKNOWN_PROCESS_OUTCOME', 'CONTENT_BOUNDS_OR_PATH_DENIAL', 'INTERNAL_ERROR',
    ]) {
      assert.equal(ContractErrorCodeSchema.parse(code), code);
    }
    const err = new ContractError({ errorCode: 'CANCELLED', message: 'canceled', correlationId: 'req-c' });
    assert.equal(err.toJSON().errorCode, 'CANCELLED');
  });

  it('14. Project grants and security principals enforce boundary separation', () => {
    const principal = SecurityPrincipalV1Schema.parse({
      id: 'ext-user-1',
      kind: 'browser_extension',
      authenticated: true,
      pairingTokenHash: 'a'.repeat(64),
    });
    assert.equal(principal.kind, 'browser_extension');

    const grant = ProjectGrantV1Schema.parse({
      schemaVersion: SCHEMA_VERSION_V1,
      grantId: createAuthorizationGrantId('grant-001'),
      projectId: createProjectId('proj-centcom'),
      principalId: principal.id,
      pluginId: createPluginId('plugin.codex'),
      allowedOperations: [createOperationId('exec')],
      maxEffectClass: 'write_project' as const,
      grantedAt: new Date().toISOString(),
      requiresConfirmation: true,
    });
    assert.equal(grant.maxEffectClass, 'write_project');
    assert.equal(grant.requiresConfirmation, true);
  });

  it('15. Git context records truthful working tree state', () => {
    const gitState = GitWorkingTreeStateV1Schema.parse({
      schemaVersion: SCHEMA_VERSION_V1,
      projectId: createProjectId('proj-centcom'),
      branch: 'main',
      headCommit: 'e0758c35cfb073f4e1577a119561b369c76ffda6',
      clean: false,
      dirtyFiles: ['README.md'],
      untrackedFiles: [],
      observedAt: new Date().toISOString(),
    });
    assert.equal(gitState.clean, false);
    assert.equal(gitState.branch, 'main');

    // Non-40-hex commit hash fails validation
    assert.throws(() =>
      GitWorkingTreeStateV1Schema.parse({
        ...gitState,
        headCommit: 'invalid-commit-hash',
      })
    );
  });

  it('16. K04 MCP and K12 Composer contracts define explicit boundaries', () => {
    // K04: MCP tool invocation request
    const mcpReq = McpToolInvocationRequestV1Schema.parse({
      schemaVersion: SCHEMA_VERSION_V1,
      requestId: 'mcp-req-001',
      mcpPrincipalId: 'chatgpt-mcp-agent',
      toolName: 'read_project_file',
      arguments: { relativePath: 'README.md' },
      requestedAt: new Date().toISOString(),
    });
    assert.equal(mcpReq.toolName, 'read_project_file');

    // K12: Composer insertion boundary
    const insertion = ComposerInsertionV1Schema.parse({
      schemaVersion: SCHEMA_VERSION_V1,
      cargo: {
        schemaVersion: SCHEMA_VERSION_V1,
        shipmentId: createShipmentId('ship-101'),
        runId: createRunId('run-101'),
        conversationId: 'conv-abc',
        userApproved: true,
        markdownSnippet: '# Results\nTask completed.',
        selectedArtifactIds: [createArtifactId('art-001')],
        generatedAt: new Date().toISOString(),
      },
      insertionMode: 'CLIPBOARD_FALLBACK',
      status: 'COPIED_TO_CLIPBOARD',
      timestamp: new Date().toISOString(),
    });
    assert.equal(insertion.insertionMode, 'CLIPBOARD_FALLBACK');
  });

  it('17. AgentDriver contract extends PluginDriver with optional interactive methods', () => {
    const dummyAgentDriver: AgentDriver = {
      async probe() {
        return {
          schemaVersion: SCHEMA_VERSION_V1,
          pluginId: createPluginId('plugin.agent'),
          installed: true,
          version: '1.0.0',
          executablePath: 'C:\\bin\\agent.exe',
          availableOperations: [createOperationId('exec')],
          supportedEffectClasses: ['write_project'],
          probedAt: new Date().toISOString(),
        };
      },
      async invoke() {
        return {
          runId: createRunId('run-001'),
          accepted: true,
          pid: 1234,
          startedAt: new Date().toISOString(),
        };
      },
      async *observe() {},
      async cancel() {
        return {
          runId: createRunId('run-001'),
          cancelled: true,
          timestamp: new Date().toISOString(),
        };
      },
      async collect() {
        return {
          runId: createRunId('run-001'),
          exitCode: 0,
          durationMs: 100,
          outputSummary: 'ok',
          completedAt: new Date().toISOString(),
        };
      },
      async submitTurn() {
        return {
          runId: createRunId('run-002'),
          accepted: true,
          startedAt: new Date().toISOString(),
        };
      },
    };

    assert.ok(dummyAgentDriver.submitTurn);
    assert.equal(typeof dummyAgentDriver.probe, 'function');
  });
});

describe('SW-052 additive opt-in inputTransport (stdin) compatibility', () => {
  const baseOp = (extra: Record<string, unknown> = {}) => ({
    id: createOperationId('exec'),
    name: 'Execute task',
    description: 'Executes turn in project',
    effectClass: 'read' as const,
    inputSchema: {},
    executablePolicy: { executable: 'node.exe', args: ['a.js'], allowShell: false as const, windowsHide: true as const, stdio: ['ignore', 'pipe', 'pipe'] as const },
    timeoutMs: 1000,
    outputBounds: { maxOutputBytes: 1024 },
    projectCwdRequired: true,
    ...extra,
  });
  const manifest = (op: Record<string, unknown>) => ({
    schemaVersion: SCHEMA_VERSION_V1, id: createPluginId('plugin.x'), kind: 'agent' as const, name: 'x', version: '1', description: 'x', state: 'registered' as const,
    operations: { [createOperationId('exec')]: op },
  });

  it('a V1 operation without the field parses unchanged and has no inputTransport', () => {
    const parsed = PluginManifestV1Schema.parse(manifest(baseOp()));
    assert.equal(parsed.operations['exec'].inputTransport, undefined);
  });
  it('the frozen V1 stdio tuple still rejects a pipe stdin; stdin delivery is only expressible through the new field', () => {
    assert.throws(() => ExecutablePolicyV1Schema.parse({ executable: 'x', args: [], allowShell: false, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] }));
    const parsed = PluginManifestV1Schema.parse(manifest(baseOp({ inputTransport: { kind: 'stdin_utf8', maxBytes: 32768 } })));
    assert.deepEqual(parsed.operations['exec'].inputTransport, { kind: 'stdin_utf8', maxBytes: 32768 });
  });
  it('the field is strict: other kinds, zero, fractional and over-ceiling sizes are rejected', () => {
    for (const bad of [{ kind: 'argv', maxBytes: 10 }, { kind: 'stdin_utf8', maxBytes: 0 }, { kind: 'stdin_utf8', maxBytes: 1.5 }, { kind: 'stdin_utf8', maxBytes: 32769 }, { kind: 'stdin_utf8' }, 'stdin_utf8']) {
      assert.throws(() => PluginManifestV1Schema.parse(manifest(baseOp({ inputTransport: bad }))), JSON.stringify(bad));
    }
  });
});
