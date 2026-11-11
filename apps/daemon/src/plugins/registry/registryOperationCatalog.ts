import { createOperationCatalog, OperationCatalogError, type OperationCatalog } from './operationCatalog.js';
import type { VerifiedCapabilityRegistry } from './verifiedCapabilityRegistry.js';

/**
 * C04 bridge (SW-051): builds the existing immutable OperationCatalog (the C03 operation-effect resolver) from operations that
 * trusted local composition explicitly selects out of the pinned registry. For each selection the registry re-reads and re-hashes
 * the pinned executable; the effect class comes ONLY from the pinned manifest, never from the caller. Anything unknown, changed or
 * missing refuses the whole catalog. The result means "this exact pinned operation was selected by trusted composition"; it is not a
 * behavioral capability probe, an enablement for any principal, or a grant. Nothing here starts a process.
 */
export async function createOperationCatalogFromRegistry(
  registry: VerifiedCapabilityRegistry,
  selections: ReadonlyArray<Readonly<{ pluginId: string; operationId: string }>>
): Promise<OperationCatalog> {
  if (!Array.isArray(selections) || selections.length === 0) throw new OperationCatalogError('selections must be a non-empty array');
  const definitions = [];
  for (const s of selections) {
    if (typeof s !== 'object' || s === null || typeof s.pluginId !== 'string' || typeof s.operationId !== 'string') {
      throw new OperationCatalogError('malformed selection');
    }
    const inspected = await registry.inspectOperation(s.pluginId, s.operationId);
    if (!inspected.ok) throw new OperationCatalogError(`selection not pinned: ${inspected.reason}`);
    definitions.push({
      pluginId: inspected.record.pluginId,
      operationId: inspected.operation.operationId,
      effectClass: inspected.operation.effectClass,
      verified: true as const,
    });
  }
  return createOperationCatalog(definitions);
}
