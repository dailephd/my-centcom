import { createHash } from 'node:crypto';
import { GatewayDocumentationSchema } from '@my-centcom/contracts';

/** Explicitly reviewed source snapshot, supplied only by trusted local composition.
 * B2 owns automatic discovery/matching. This reader performs no filesystem/network operation.
 */
export interface ApprovedGatewayDocumentation {
  section: string;
  text: string;
  sha256: string;
  sourceVersion: string;
}
export function readApprovedGatewayDocumentation(toolId: string, installedVersion: string, docsRevision: string, approved: readonly ApprovedGatewayDocumentation[], section = 'overview') {
  const page = approved.find(p => p.section === section);
  if (!page || page.sourceVersion !== installedVersion || createHash('sha256').update(page.text).digest('hex') !== page.sha256) return undefined;
  const parsed = GatewayDocumentationSchema.safeParse({ toolId, installedVersion, docsRevision, section: page.section, text: page.text, digest: page.sha256, sourceVersion: page.sourceVersion });
  return parsed.success ? parsed.data : undefined;
}
