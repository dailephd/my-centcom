import type { EffectClassName, OperationEffectResolver } from '../../projects/pairedAuthority.js';

/**
 * C04 (minimal, provider-neutral): the single immutable catalog of locally verified operations.
 * Only trusted composition code constructs it; HTTP input can never add, edit or assert a definition.
 * No driver, executable or process configuration lives here.
 */

export interface OperationDefinition {
  readonly pluginId: string;
  readonly operationId: string;
  readonly effectClass: EffectClassName;
  readonly verified: true;
}

export interface OperationCatalog {
  readonly size: number;
  /** Compatible with PairedAuthority's required resolveVerifiedOperationEffect dependency. */
  readonly resolve: OperationEffectResolver;
}

const EFFECT_CLASSES: readonly string[] = ['read', 'write_project', 'external_network', 'destructive'];
const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

export class OperationCatalogError extends Error {
  constructor(reason: string) {
    super(`OPERATION_CATALOG_REJECTED: ${reason}`);
    this.name = 'OperationCatalogError';
  }
}

const keyOf = (pluginId: string, operationId: string): string => JSON.stringify([pluginId, operationId]);

/** The default catalog is empty, so a freshly started secure daemon admits nothing. */
export function createOperationCatalog(definitions: readonly OperationDefinition[] = []): OperationCatalog {
  if (!Array.isArray(definitions)) throw new OperationCatalogError('definitions must be an array');
  const entries = new Map<string, Readonly<{ effectClass: EffectClassName; verified: true }>>();
  for (const d of definitions as readonly OperationDefinition[]) {
    if (typeof d !== 'object' || d === null) throw new OperationCatalogError('definition must be an object');
    // Copy the primitive fields once; later mutation of the caller's object cannot reach the catalog.
    const { pluginId, operationId, effectClass, verified } = d;
    if (typeof pluginId !== 'string' || !ID_PATTERN.test(pluginId)) throw new OperationCatalogError('malformed pluginId');
    if (typeof operationId !== 'string' || !ID_PATTERN.test(operationId)) throw new OperationCatalogError('malformed operationId');
    if (typeof effectClass !== 'string' || !EFFECT_CLASSES.includes(effectClass)) throw new OperationCatalogError('unknown effect class');
    if (verified !== true) throw new OperationCatalogError('definition is not verified');
    const key = keyOf(pluginId, operationId);
    if (entries.has(key)) throw new OperationCatalogError('duplicate operation identity');
    entries.set(key, Object.freeze({ effectClass: effectClass as EffectClassName, verified: true as const }));
  }
  const resolve: OperationEffectResolver = (op) => {
    if (typeof op !== 'object' || op === null || typeof op.pluginId !== 'string' || typeof op.operationId !== 'string') return undefined;
    const hit = entries.get(keyOf(op.pluginId, op.operationId));
    return hit ? { effectClass: hit.effectClass, verified: true } : undefined;
  };
  return Object.freeze({ size: entries.size, resolve });
}
