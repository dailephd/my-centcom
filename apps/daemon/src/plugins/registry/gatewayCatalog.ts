import { createHash } from 'node:crypto';
import { GatewayCatalogEntrySchema, type GatewayCatalogEntry } from '@my-centcom/contracts';
import type { VerifiedCapabilityRegistry } from './verifiedCapabilityRegistry.js';
import { readApprovedGatewayDocumentation, type ApprovedGatewayDocumentation } from '../../context/gatewayDocumentation.js';

/** A disclosure review references the existing registry identity, never a second registration. */
export interface GatewayRegistrationReview {
  toolId: string;
  manifestFingerprint: string;
  installedVersion: string;
  displayName: string;
  documentation: readonly ApprovedGatewayDocumentation[];
  execution?: {qualification:'QUALIFIED';enabled:boolean;operations:readonly string[]};
}
export function createGatewayCatalog(registry: VerifiedCapabilityRegistry, reviews: readonly GatewayRegistrationReview[], installed?: {reviews():Promise<GatewayRegistrationReview[]>}) {
  if (reviews.length > 256 || new Set(reviews.map(r => r.toolId)).size !== reviews.length) throw new Error('GATEWAY_REVIEW_INVALID');
  // Snapshot trusted approval; subsequent caller mutations do not change disclosure.
  const approved = structuredClone(reviews);
  const revision = (value: unknown) => createHash('sha256').update(JSON.stringify(value)).digest('hex');
  async function selected(toolId: string): Promise<{ entry: GatewayCatalogEntry; review: GatewayRegistrationReview } | undefined> {
    const review = approved.find(r => r.toolId === toolId) ?? (await installed?.reviews())?.find(r=>r.toolId===toolId);
    if (!review) return undefined;
    const found = await registry.revalidate(toolId);
    if (!found.ok || found.record.manifestFingerprint !== review.manifestFingerprint || found.record.version !== review.installedVersion) return undefined;
    const docsRevision = revision(review.documentation);
    const parsed = GatewayCatalogEntrySchema.safeParse({ toolId, displayName: review.displayName, installedVersion: review.installedVersion, docsRevision,
      registrationState: 'REVIEWED', identityPinned: true, qualification: review.execution?.qualification??'NOT_VERIFIED', enabled: review.execution?.enabled??false,
      operations: found.record.operations.map(o => ({ operationId: o.operationId, inputSchemaDigest: o.inputSchemaDigest, effects: [o.effectClass], availability: review.execution?.enabled&&review.execution.operations.includes(o.operationId)?'AVAILABLE':'CAPABILITY_UNAVAILABLE', permissionRequired: true, limits: { timeoutMs: o.timeoutMs, maxOutputBytes: Math.min(o.maxOutputBytes, 65536) } })),
    });
    return parsed.success ? { entry: parsed.data, review } : undefined;
  }
  return {
    reviewedToolIds: () => [...new Set([...approved.map(r => r.toolId),...registry.list().map(r=>r.pluginId)])].sort(),
    entry: async (toolId: string) => (await selected(toolId))?.entry,
    documentation: async (toolId: string, section?: string) => {
      const s = await selected(toolId);
      return s ? readApprovedGatewayDocumentation(toolId, s.entry.installedVersion, s.entry.docsRevision, s.review.documentation, section) : undefined;
    },
  };
}
export type GatewayCatalog = ReturnType<typeof createGatewayCatalog>;
