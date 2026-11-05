import { z } from 'zod';
import {
  SchemaVersionV1Schema,
  ArtifactIdSchema,
  RunIdSchema,
  ProjectIdSchema,
  ShipmentIdSchema,
} from './identity.js';

export const EvidenceSourceSchema = z.enum([
  'run_output',
  'report_file',
  'git_diff',
  'telemetry',
  'test_receipt',
]);
export type EvidenceSource = z.infer<typeof EvidenceSourceSchema>;

/**
 * Durable Artifact Record.
 * Invariant: Must strictly distinguish mutable source paths from immutable content snapshots.
 */
export const ArtifactRecordV1Schema = z.object({
  schemaVersion: SchemaVersionV1Schema,
  artifactId: ArtifactIdSchema,
  runId: RunIdSchema,
  projectId: ProjectIdSchema,
  mutableSourcePath: z.string().min(1),
  immutableSnapshotSha256: z.string().regex(/^[a-f0-9]{64}$/i),
  contentSnapshot: z.string(),
  sizeBytes: z.number().int().nonnegative(),
  evidenceSource: EvidenceSourceSchema,
  snapshotObservedAt: z.string().datetime(),
  mimeType: z.string().default('text/plain'),
});
export type ArtifactRecordV1 = z.infer<typeof ArtifactRecordV1Schema>;

/**
 * Item within a shipment selection.
 */
export const ShipmentItemV1Schema = z.object({
  artifactId: ArtifactIdSchema,
  sha256: z.string().regex(/^[a-f0-9]{64}$/i),
  sourcePathAtSnapshot: z.string().min(1),
});
export type ShipmentItemV1 = z.infer<typeof ShipmentItemV1Schema>;

/**
 * Shipment Selection Contract.
 * Invariant: No artifact shipment may depend solely on a mutable pathname or an agent's unverified prose claim.
 */
export const ShipmentSelectionV1Schema = z.object({
  schemaVersion: SchemaVersionV1Schema,
  shipmentId: ShipmentIdSchema,
  runId: RunIdSchema,
  selectedItems: z.array(ShipmentItemV1Schema).min(1),
  markdownPresentation: z.string().min(1),
  selectedAt: z.string().datetime(),
  selectionApprovedByUser: z.boolean(),
});
export type ShipmentSelectionV1 = z.infer<typeof ShipmentSelectionV1Schema>;

/**
 * Verification helper: Validates that every item in the shipment is backed by an
 * immutable, hash-verified snapshot and not merely a mutable pathname.
 */
export const verifyShipmentProvenance = (
  selection: ShipmentSelectionV1,
  availableArtifacts: Map<string, ArtifactRecordV1>
): boolean => {
  for (const item of selection.selectedItems) {
    const artifact = availableArtifacts.get(item.artifactId);
    if (!artifact) {
      throw new Error(`Shipment error: Artifact ${item.artifactId} not found in durable store`);
    }
    if (artifact.immutableSnapshotSha256.toLowerCase() !== item.sha256.toLowerCase()) {
      throw new Error(
        `Shipment error: Artifact ${item.artifactId} SHA-256 digest mismatch. Snapshot is tampered or stale.`
      );
    }
  }
  return true;
};
