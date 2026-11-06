import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

/**
 * SW-060 test-owned process wrapper around the REAL production startup path. Unlike tests/fixtures/b04SecureStartupFixture.mjs it injects NO launcher, NO
 * operation catalog and NO prompt cap: it calls startSecureDaemon exactly as the ordinary entry point does (apps/daemon/src/bootstrap/main.ts), except that
 * the operator console is attached to this process's stdin/stdout with allowInjectedTestStreams (banner TEST_OPERATOR_INPUT: a test, not a human at a TTY).
 * Everything that can run is therefore whatever the operator provisions through that console and what the ledger re-verifies at startup.
 *
 * Usage: node b06ProductionStartupFixture.mjs <config.json>
 * stdout: READY port=<n> pid=<pid> recovered=<n> provisioned=<enabled> invalidated=<n> | STARTUP_FAILURE <code> | operator console lines
 */

const cfg = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const dist = (rel) => import(pathToFileURL(join(cfg.root, 'apps', 'daemon', 'dist', ...rel.split('/'))).href);

async function main() {
  const { startSecureDaemon } = await dist('bootstrap/secureMain.js');
  const server = await startSecureDaemon({
    projectRoot: cfg.root,
    dataRoot: cfg.dataRoot,
    approvedProject: cfg.approvedProject,
    operatorConsole: { input: process.stdin, output: process.stdout, allowInjectedTestStreams: true },
    devSmokeProfiles: cfg.devSmokeProfiles === true, // SW-061: the benign reference profiles exist only when a start asks for them
    port: cfg.port,
  });
  console.log(`READY port=${server.port} pid=${process.pid} recovered=${server.recovered} provisioned=${server.provisioned?.enabled ?? -1} invalidated=${server.provisioned?.invalidated.length ?? -1}`);
  for (const k of server.provisioned?.invalidated ?? []) console.log(`INVALIDATED ${k}`);
  const shutdown = async () => { try { await server.close(); } finally { process.exit(0); } };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
  if (server.operator) { await server.operator.run(); await shutdown(); }
}

main().catch((e) => {
  console.log(`STARTUP_FAILURE ${typeof e?.code === 'string' ? e.code : 'UNEXPECTED'}`);
  process.exit(1);
});
