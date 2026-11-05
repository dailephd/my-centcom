import { z } from 'zod';
import {
  SchemaVersionV1Schema,
  PromptSnapshotIdSchema,
  ProjectIdSchema,
} from './identity.js';

/**
 * Prompt snapshot captured from ChatGPT Web conversation tab.
 */
export const PromptSnapshotV1Schema = z.object({
  schemaVersion: SchemaVersionV1Schema,
  promptSnapshotId: PromptSnapshotIdSchema,
  projectId: ProjectIdSchema,
  conversationId: z.string().min(1),
  turnIndex: z.number().int().nonnegative(),
  rawPrompt: z.string().min(1),
  capturedAt: z.string().datetime(),
  selectionRange: z
    .object({
      start: z.number().int().nonnegative(),
      end: z.number().int().nonnegative(),
    })
    .optional(),
});
export type PromptSnapshotV1 = z.infer<typeof PromptSnapshotV1Schema>;

/**
 * Request contract for bounded project file retrieval.
 */
export const BoundedFileRequestV1Schema = z.object({
  schemaVersion: SchemaVersionV1Schema,
  projectId: ProjectIdSchema,
  relativePath: z.string().min(1),
  maxBytes: z.number().int().positive().max(10 * 1024 * 1024), // 10MB bound
  maxLines: z.number().int().positive().optional(),
  encoding: z.enum(['utf-8', 'ascii', 'base64']).default('utf-8'),
});
export type BoundedFileRequestV1 = z.infer<typeof BoundedFileRequestV1Schema>;

/**
 * Response contract for bounded project file retrieval.
 */
export const BoundedFileResponseV1Schema = z.object({
  schemaVersion: SchemaVersionV1Schema,
  projectId: ProjectIdSchema,
  relativePath: z.string().min(1),
  canonicalPath: z.string().min(1),
  sizeBytes: z.number().int().nonnegative(),
  lineCount: z.number().int().nonnegative(),
  truncated: z.boolean(),
  content: z.string(),
  sha256: z.string().regex(/^[a-f0-9]{64}$/i),
  retrievedAt: z.string().datetime(),
});
export type BoundedFileResponseV1 = z.infer<typeof BoundedFileResponseV1Schema>;

/**
 * Pure path containment boundary check.
 * Invariant: Must compare canonical physical paths to prevent NTFS junction / symlink escapes.
 */
export const assertPathContained = (
  canonicalRoot: string,
  canonicalTarget: string
): boolean => {
  const normRoot = canonicalRoot.toLowerCase().replace(/\\/g, '/').replace(/\/+$/, '');
  const normTarget = canonicalTarget.toLowerCase().replace(/\\/g, '/');

  if (normTarget === normRoot || normTarget.startsWith(normRoot + '/')) {
    return true;
  }
  throw new Error(
    `Security denial: Target path '${canonicalTarget}' escapes canonical project root '${canonicalRoot}'`
  );
};

/**
 * Git Working Tree State Record (C07 Project Context & Git Service).
 * Invariant: Captures truthful Git status, branch, and commit evidence without ungrounded claims.
 */
export const GitWorkingTreeStateV1Schema = z.object({
  schemaVersion: SchemaVersionV1Schema,
  projectId: ProjectIdSchema,
  branch: z.string().min(1),
  headCommit: z.string().regex(/^[a-f0-9]{40}$/i),
  clean: z.boolean(),
  dirtyFiles: z.array(z.string()),
  untrackedFiles: z.array(z.string()),
  observedAt: z.string().datetime(),
});
export type GitWorkingTreeStateV1 = z.infer<typeof GitWorkingTreeStateV1Schema>;
