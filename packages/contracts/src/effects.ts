import { z } from 'zod';

/**
 * Bounded effect classes for all plugin operations.
 * Invariant: Every operation must be classified into one of these explicit categories.
 */
export const EffectClassSchema = z.enum([
  'read',
  'write_project',
  'external_network',
  'destructive',
]);
export type EffectClass = z.infer<typeof EffectClassSchema>;

/**
 * Effective security tier for process and filesystem containment.
 * Invariant: OS_ENFORCED must not be claimed unless kernel/OS containment is implemented and verified.
 */
export const SecurityTierSchema = z.enum([
  'PATH_CHECKS_ONLY',
  'OS_ENFORCED',
]);
export type SecurityTier = z.infer<typeof SecurityTierSchema>;

/** Requested and observed identities use one vocabulary; neither value implies isolation. */
export const ExecutionIdentitySchema = z.enum(['CALLER_TOKEN', 'RESTRICTED_LOW_INTEGRITY']);
export type ExecutionIdentity = z.infer<typeof ExecutionIdentitySchema>;
export const TRUSTED_INSTALLED_CLI_CALLER = 'TRUSTED_INSTALLED_CLI_CALLER' as const;

/**
 * Policy governing child process execution for command and agent plugins.
 * Invariant: Arbitrary shell-string passthrough is strictly forbidden (allowShell must be false).
 */
export const ExecutablePolicyV1Schema = z.object({
  executable: z.string().min(1),
  args: z.array(z.string()),
  allowShell: z.literal(false),
  windowsHide: z.literal(true),
  stdio: z.tuple([
    z.literal('ignore'),
    z.literal('pipe'),
    z.literal('pipe'),
  ]),
});
export type ExecutablePolicyV1 = z.infer<typeof ExecutablePolicyV1Schema>;

/**
 * Output boundary constraints to protect memory and storage bounds.
 */
export const OutputBoundsV1Schema = z.object({
  maxOutputBytes: z.number().int().positive().max(50 * 1024 * 1024), // 50MB upper limit
  maxLineCount: z.number().int().positive().optional(),
});
export type OutputBoundsV1 = z.infer<typeof OutputBoundsV1Schema>;
