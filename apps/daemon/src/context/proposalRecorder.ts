import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

/**
 * C07 PROPOSAL RECORDER (SW-080). The ONLY write capability in the MCP adapter's closure, deliberately isolated in its own tiny module so that the read service and the protocol
 * adapter stay write-free (a source-inspection test pins both facts).
 *
 * It does one thing: create ONE new file, with an exclusive-create flag, whose name must match the fixed envelope pattern, inside the single directory it was constructed with.
 * It never overwrites, deletes, renames, follows a caller-supplied path or touches the project. The content is data the daemon will re-validate before it believes any of it.
 */

export type RecordOutcome = 'OK' | 'EXISTS' | 'FAILED';
const NAME = /^cap\.[A-Za-z0-9_-]{16,64}\.[a-f0-9]{16}\.proposal\.json$/;
export const PROPOSAL_ENVELOPE_MAX_BYTES = 600_000;

export function createProposalRecorder(dir: string): (fileName: string, text: string) => RecordOutcome {
  return (fileName, text) => {
    if (typeof fileName !== 'string' || !NAME.test(fileName) || typeof text !== 'string' || Buffer.byteLength(text, 'utf8') > PROPOSAL_ENVELOPE_MAX_BYTES) return 'FAILED';
    try {
      mkdirSync(dir, { recursive: true });
      writeFileSync(join(dir, fileName), text, { encoding: 'utf8', flag: 'wx' });
      return 'OK';
    } catch (e) {
      return (e as NodeJS.ErrnoException).code === 'EEXIST' ? 'EXISTS' : 'FAILED';
    }
  };
}
