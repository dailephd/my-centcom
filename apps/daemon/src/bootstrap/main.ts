import { realpathSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { FastifyInstance } from 'fastify';
import { createM03App } from './app.js';
import { M03Dependencies } from '../transports/http/dispatch.js';
import { FakePluginDriver } from '../plugins/drivers/fakePluginDriver.js';
import { authorizeM03Fixture } from '../projects/fixtureAuthorization.js';
import { createInMemoryCoordinator } from '../runs/inMemoryCoordinator.js';
import { SecureStartupError, startSecureDaemon } from './secureMain.js';

export interface DaemonServer {
  port: number;
  url: string;
  app: FastifyInstance;
  close: () => Promise<void>;
}

/**
 * Starts the M03 Fastify daemon binding strictly to loopback 127.0.0.1.
 * Supports port 0 for automatic ephemeral port assignment.
 */
export async function startM03Daemon(
  dependencies: M03Dependencies,
  port: number = 0
): Promise<DaemonServer> {
  const app = createM03App(dependencies);

  await app.listen({
    port,
    host: '127.0.0.1',
  });

  const addresses = app.server.address();
  let boundPort = port;
  if (addresses && typeof addresses === 'object') {
    boundPort = addresses.port;
  }

  const url = `http://127.0.0.1:${boundPort}`;

  return {
    port: boundPort,
    url,
    app,
    close: async () => {
      await app.close();
    },
  };
}

/** Default entry: nonexecuting secure daemon; fails closed without an explicit verified project root. */
async function mainSecure() {
  const rawPort = process.env.PORT;
  const port = rawPort === undefined || rawPort === '' ? 0 : /^\d{1,5}$/.test(rawPort) ? Number(rawPort) : -1;
  // The attended operator console exists only when the operator deliberately asks for it AND both streams are a
  // real terminal. A redirected or piped stdin/stdout never gets a secret-issuing console (checked before any
  // data directory or database is touched).
  const wantConsole = process.argv.includes('--operator-console');
  if (wantConsole && !(process.stdin.isTTY === true && process.stdout.isTTY === true)) {
    throw new SecureStartupError('OPERATOR_TTY_REQUIRED');
  }
  const approvedRoot = process.env.MY_CENTCOM_APPROVED_PROJECT_ROOT;
  const server = await startSecureDaemon({
    projectRoot: process.env.MY_CENTCOM_PROJECT_ROOT ?? '',
    dataRoot: process.env.MY_CENTCOM_DATA_ROOT || undefined,
    approvedProject: approvedRoot ? { projectId: process.env.MY_CENTCOM_APPROVED_PROJECT_ID || 'project.primary', root: approvedRoot } : undefined,
    operatorConsole: wantConsole ? { input: process.stdin, output: process.stdout } : undefined,
    devSmokeProfiles: process.env.MY_CENTCOM_DEV_SMOKE === '1',
    // SW-062: started by the native bootstrap host (or the setup self-test): take the single-instance lock and publish the runtime record.
    publishRuntime: process.env.MY_CENTCOM_PUBLISH_RUNTIME === '1',
    port,
  });
  console.log(`[daemon] my-centcom secure nonexecuting daemon listening at ${server.url}`);
  if (process.env.MY_CENTCOM_DEV_SMOKE === '1') console.log('[daemon] DEV_SMOKE profiles are ENABLED (benign reference operations are offered to the operator console). Not a production setting.');
  installShutdown(server.close);
  if (server.operator) {
    await server.operator.run(); // returns on quit, end of input, or close; then the daemon is closed through its normal path
    await server.close();
    process.exit(0);
  }
}

function installShutdown(close: () => Promise<void>) {
  const shutdown = async () => {
    console.log('[daemon] Shutting down cleanly...');
    await close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

/**
 * Direct execution. Secure (nonexecuting) is the default. The legacy fixture daemon, with its
 * hard-coded token, starts ONLY with BOTH MY_CENTCOM_MODE=fixture and MY_CENTCOM_ALLOW_FIXTURE=1.
 */
async function main() {
  const mode = process.env.MY_CENTCOM_MODE;
  if (mode === 'fixture') {
    if (process.env.MY_CENTCOM_ALLOW_FIXTURE !== '1') {
      console.error('[daemon] Startup failure: FIXTURE_MODE_NOT_ENABLED');
      process.exit(1);
    }
    return mainFixture();
  }
  if (mode !== undefined && mode !== '' && mode !== 'secure') {
    console.error('[daemon] Startup failure: MODE_INVALID');
    process.exit(1);
  }
  try {
    await mainSecure();
  } catch (err) {
    console.error(`[daemon] Startup failure: ${err instanceof SecureStartupError ? err.code : 'SECURE_STARTUP_FAILED'}`);
    process.exit(1);
  }
}

/** Legacy fixture entry (explicit opt-in only). */
async function mainFixture() {
  const driver = new FakePluginDriver();
  const coordinator = createInMemoryCoordinator(driver);
  const expectedToken = process.env.M03_FIXTURE_TOKEN || 'fixture-token-m03';

  const server = await startM03Daemon({
    driver,
    authorize: authorizeM03Fixture,
    coordinator,
    expectedToken,
  }, Number(process.env.PORT || 0));

  console.log(`[daemon] my-centcom M03 daemon listening at ${server.url}`);
  installShutdown(server.close);
}

/**
 * True only when this module is the process entry script. Compares canonical filesystem paths
 * (never a file URL against a raw path, which breaks on percent-encoded characters such as spaces).
 */
function isDirectExecution(): boolean {
  const entry = process.argv[1];
  if (!entry) {
    return false;
  }
  try {
    const canonical = (p: string) => {
      const real = realpathSync(resolve(p));
      return process.platform === 'win32' ? real.toLowerCase() : real;
    };
    return canonical(fileURLToPath(import.meta.url)) === canonical(entry);
  } catch {
    return false;
  }
}

// Only run main if executed directly; importing this module never starts a listener.
if (isDirectExecution()) {
  main().catch((err) => {
    console.error('[daemon] Startup failure:', err);
    process.exit(1);
  });
}
