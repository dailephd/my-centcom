import {ExecutionTelemetry} from '../../apps/daemon/dist/storage/executionTelemetry.js';
/**
 * SW-055 TEST-OWNED bootstrap: runs the REAL compiled startSecureDaemon factory in its own OS process, with a TRUSTED, construction-time,
 * non-model launcher built from the daemon's OWN ledger/authority owners, and the REAL attended-operator-console code driven over this
 * process's stdin/stdout (allowInjectedTestStreams: banner TEST_OPERATOR_INPUT; a test, not a human).
 *
 * This is NOT the ordinary production entry point (apps/daemon/dist/bootstrap/main.js, which supplies no launcher and stays nonexecuting).
 * It is a production factory exercised with test-only dependencies. The only program it can run is the digest-pinned deterministic Node
 * fixture script registered below under the RESTRICTED_LOW_INTEGRITY Job supervisor; nothing is selectable by HTTP, environment or arguments
 * other than the config file the test writes. No model, no network, no installed CLI.
 *
 * Usage: node b04SecureStartupFixture.mjs <config.json>
 * stdout (line protocol): READY port=<n> | STARTUP_FAILURE <code> | operator console lines (PAIR/GRANT/APPROVE/ERR/NOTICE)
 */
import { readFileSync, realpathSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const cfg = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const dist = (rel) => import(pathToFileURL(join(cfg.root, 'apps', 'daemon', 'dist', ...rel.split('/'))).href);

const NODE = realpathSync.native(process.execPath);
const NODE_FLAGS = ['--preserve-symlinks', '--preserve-symlinks-main'];
const P = cfg.pluginId;

async function main() {
  const [{ startSecureDaemon, SecureStartupError }, { RunExecutor }, { createVerifiedCapabilityRegistry }, { createOperationCatalogFromRegistry }, { createFiniteCliDriver, PROMPT_PLACEHOLDER }, { createGitObserver }, { createWindowsJobSupervisor }] = await Promise.all([
    dist('bootstrap/secureMain.js'), dist('runs/runExecutor.js'), dist('plugins/registry/verifiedCapabilityRegistry.js'), dist('plugins/registry/registryOperationCatalog.js'),
    dist('plugins/drivers/finiteCliDriver.js'), dist('context/gitObservation.js'), dist('runtime/windows/windowsJobSupervisor.js'),
  ]);

  const stdinOp = (id, mode, extra = []) => ({
    id, name: id, description: 'SW-055 fixture ' + mode, effectClass: 'read', inputSchema: {},
    executablePolicy: { executable: 'node.exe', args: [...NODE_FLAGS, cfg.fixture, 'exec', '--json', '--mode', mode, ...extra], allowShell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] },
    timeoutMs: 40000, outputBounds: { maxOutputBytes: 65536 }, projectCwdRequired: true, inputTransport: { kind: 'stdin_utf8', maxBytes: 32768 },
  });
  const argvOp = (id) => {
    const o = stdinOp(id, 'answer'); delete o.inputTransport;
    o.executablePolicy.args = [...NODE_FLAGS, cfg.fixture, 'exec', '--json', '--mode', 'answer', '--', PROMPT_PLACEHOLDER];
    return o;
  };
  const ops = [stdinOp('op.stdin', 'stdin-echo'), stdinOp('op.stall', 'stdin-stall', ['--tag', cfg.stallTag]), argvOp('op.answer')];

  const registry = createVerifiedCapabilityRegistry();
  await registry.register({
    manifestJson: JSON.stringify({ schemaVersion: 1, id: P, kind: 'agent', name: P, version: '0.0.0-fixture', description: 'SW-055 benign fixture CLI', state: 'registered', operations: Object.fromEntries(ops.map((o) => [o.id, o])) }),
    executablePath: NODE, codeInputPaths: [cfg.fixture],
  });
  const operationCatalog = await createOperationCatalogFromRegistry(registry, ops.map((o) => ({ pluginId: P, operationId: o.id })));
  const supervisor = createWindowsJobSupervisor({ helperPath: cfg.helperPath, helperSha256: cfg.helperSha256, executionIdentity: 'RESTRICTED_LOW_INTEGRITY' });
  const driver = createFiniteCliDriver({ pluginId: P, registry, supervisor, childTempDirectory: cfg.ctmp, outputProfile: 'codex-exec-jsonl-v1', enableStdinTransport: true });
  const git = createGitObserver({ gitExecutablePath: cfg.gitExe });

  const server = await startSecureDaemon({
    projectRoot: cfg.root,
    dataRoot: cfg.dataRoot,
    operationCatalog,
    approvedProject: cfg.approvedProject,
    operatorConsole: { input: process.stdin, output: process.stdout, allowInjectedTestStreams: true },
    port: cfg.port,
    promptCapBytes: (pluginId, operationId) => registry.get(pluginId)?.operations.find((o) => o.operationId === operationId)?.inputTransport?.maxBytes ?? 16384,
    createRunLauncher: ({ ledger, authority }) => {
      const executor = new RunExecutor(ledger, authority, driver, git, Date.now, {telemetry: new ExecutionTelemetry(ledger), requireTelemetry:true});
      const inflight = new Map();
      return {
        launch(principalId, runId) { inflight.set(runId, executor.execute(principalId, runId).catch(() => undefined)); },
        async cancel(principalId, runId) { const r = await executor.cancel(principalId, runId); return r.kind === 'CANCEL_REQUESTED' ? 'REQUESTED' : r.kind === 'NOT_FOUND' ? 'NOT_FOUND' : 'NOT_EXECUTING'; },
      };
    },
  });
  console.log(`READY port=${server.port} pid=${process.pid} recovered=${server.recovered}`);
  const shutdown = async () => { try { await server.close(); } finally { process.exit(0); } };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
  if (server.operator) { await server.operator.run(); await shutdown(); }
  void SecureStartupError;
}

main().catch((e) => {
  console.log(`STARTUP_FAILURE ${typeof e?.code === 'string' ? e.code : 'UNEXPECTED'}`);
  process.exit(1);
});
