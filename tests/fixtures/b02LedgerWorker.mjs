// Test-owned worker (SW-034): one independent OS process that opens the shared SQLite file and
// attempts one durable prepareIntent. It launches nothing and never listens on a socket.
// argv: dbPath principalId mode(same|conflict|distinct) startAtEpochMs label
import { SqliteLedger } from '../../apps/daemon/dist/storage/sqliteLedger.js';
import { DurableIntentCoordinator, IdempotencyConflictError } from '../../apps/daemon/dist/runs/durableIntentCoordinator.js';

const [dbPath, principalId, mode, startAt, label] = process.argv.slice(2);
const ledger = new SqliteLedger(dbPath);
try {
  const coordinator = new DurableIntentCoordinator(ledger);
  const sleepUntil = Number(startAt);
  while (Date.now() < sleepUntil) { /* tight barrier so both processes contend together */ }
  const distinct = mode === 'distinct';
  const req = {
    schemaVersion: 1,
    requestId: distinct ? `req.worker.${label}` : 'req.worker.shared',
    projectId: 'project.disposable',
    pluginId: 'plugin.b02-neutral',
    operationId: 'op.b02-prepare',
    idempotencyKey: distinct ? `idem.worker.${label}` : 'idem.worker.shared',
    params: { prompt: mode === 'conflict' ? `prompt from ${label}` : 'identical prompt' },
    requestedAt: '2026-11-05T12:00:00.000Z',
    requiresUserApproval: true,
  };
  let result;
  try {
    const out = coordinator.prepareIntent(principalId, req);
    result = { label, kind: out.duplicate ? 'DUPLICATE' : 'CREATED', runId: out.runId };
  } catch (err) {
    result = { label, kind: err instanceof IdempotencyConflictError ? 'CONFLICT' : 'ERROR', code: err?.code ?? String(err?.message ?? err).slice(0, 80) };
  }
  process.stdout.write(JSON.stringify(result) + '\n');
} finally {
  ledger.close();
}
