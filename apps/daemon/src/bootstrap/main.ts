import { realpathSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { FastifyInstance } from 'fastify';
import { createM03App } from './app.js';
import { M03Dependencies } from '../transports/http/dispatch.js';
import { FakePluginDriver } from '../plugins/drivers/fakePluginDriver.js';
import { authorizeM03Fixture } from '../projects/fixtureAuthorization.js';
import { createInMemoryCoordinator } from '../runs/inMemoryCoordinator.js';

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

/**
 * Default startup when invoked directly.
 */
async function main() {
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

  const shutdown = async () => {
    console.log('[daemon] Shutting down cleanly...');
    await server.close();
    process.exit(0);
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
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
