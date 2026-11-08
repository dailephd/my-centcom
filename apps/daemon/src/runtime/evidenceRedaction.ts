/**
 * C06 evidence redaction (SW-068). Everything that reaches the execution-evidence store passes through here FIRST; nothing raw is ever stored.
 *
 * Rules (all deterministic, all tested with deliberately embedded secrets):
 *  - credentials: Bearer/Basic tokens, Authorization/Cookie header values, JWTs, sk-/ghp_/xox*-style keys, key=value pairs whose key names a secret, URL userinfo, query strings;
 *  - any opaque run of 32+ token characters (hex, base64, base64url) -> [MASKED];
 *  - personal data: e-mail addresses, the user name inside Windows profile paths;
 *  - private content: lines of the approved PROMPT (12+ characters) are replaced wherever they re-appear, and the TEXT of structured model output (agent_message, command
 *    output, deltas) is never stored - only its length (the output itself lives in the immutable return snapshot);
 *  - every stored line is bounded (EVIDENCE_LIMITS.maxLineChars); cutting is reported as truncated.
 */

import { EVIDENCE_LIMITS } from '@my-centcom/contracts';

const OPAQUE = /[A-Za-z0-9+/_=-]{32,}/g;
const SECRET_KEY = /((?:api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|auth(?:orization)?|token|secret|password|passwd|cookie|session(?:[_-]?id)?|bearer)["']?\s*[:=]\s*["']?)([^\s"',;&]+)/gi;
/** Output-bearing JSON keys: their string values are model/tool OUTPUT, never diagnostics. */
const CONTENT_KEYS = new Set(['text', 'content', 'output', 'aggregated_output', 'delta', 'stdout', 'stderr', 'diff', 'patch', 'command', 'arguments', 'input', 'prompt', 'reasoning']);
/** Keys whose value IS the diagnostic message and so is kept (redacted). */
const MESSAGE_KEYS = new Set(['message', 'error', 'detail', 'reason', 'status', 'code', 'type', 'kind', 'name', 'phase']);

export function redactText(raw: string, o: { promptLines?: readonly string[]; max?: number } = {}): { text: string; truncated: boolean } {
  const max = o.max ?? EVIDENCE_LIMITS.maxLineChars;
  let t = Array.from(String(raw)).map((ch) => { const c = ch.charCodeAt(0); return c < 32 && c !== 9 || c === 127 ? ' ' : ch; }).join('');
  for (const line of o.promptLines ?? []) if (line.length >= 12) t = t.split(line).join('[PROMPT_TEXT]');
  t = t
    .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/gi, '$1 [MASKED]')
    .replace(/\b(Authorization|Proxy-Authorization|Cookie|Set-Cookie|X-Api-Key)\s*:\s*(?:(?:Bearer|Basic|Token)\s+)?[^\s,;]+/gi, '$1: [MASKED]')
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*/g, '[MASKED_JWT]')
    .replace(/\b(?:sk|pk|rk|ghp|gho|ghu|ghs|xox[abprs]|AKIA)[-_A-Za-z0-9]{12,}/g, '[MASKED_KEY]')
    .replace(SECRET_KEY, (_m, k: string) => `${k}[MASKED]`)
    .replace(/(\b[a-z][a-z0-9+.-]*:\/\/)[^\s/@]+@/gi, '$1[USERINFO]@')
    .replace(/(\bhttps?:\/\/[^\s?"']+)\?[^\s"']*/gi, '$1?[QUERY]')
    .replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, '[EMAIL]')
    .replace(/([A-Za-z]:[\\/]+Users[\\/]+)[^\\/\s"']+/gi, '$1[USER]')
    .replace(OPAQUE, '[MASKED]')
    .replace(/\s+/g, ' ')
    .trim();
  return t.length > max ? { text: t.slice(0, max), truncated: true } : { text: t, truncated: false };
}

/** Summarizes ONE stdout line. A JSON frame keeps its structure and diagnostics but never its content; anything else is redacted text. */
export function summarizeStdoutLine(line: string, o: { promptLines?: readonly string[] } = {}): { text: string; truncated: boolean; parsedJson: boolean; jsonInvalid: boolean } {
  const trimmed = line.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const v: unknown = JSON.parse(trimmed);
      const walk = (x: unknown, key: string, depth: number): unknown => {
        if (typeof x === 'string') {
          if (CONTENT_KEYS.has(key) && !MESSAGE_KEYS.has(key)) return `[OMITTED ${x.length} chars]`;
          return redactText(x, { ...o, max: 300 }).text;
        }
        if (Array.isArray(x)) return depth > 4 ? '[DEEP]' : x.slice(0, 8).map((y) => walk(y, key, depth + 1));
        if (x !== null && typeof x === 'object') {
          if (depth > 4) return '[DEEP]';
          const out: Record<string, unknown> = {};
          for (const [k, y] of Object.entries(x as Record<string, unknown>).slice(0, 16)) out[k] = walk(y, k, depth + 1);
          return out;
        }
        return x;
      };
      const r = redactText(JSON.stringify(walk(v, '', 0)), { ...o, max: EVIDENCE_LIMITS.maxLineChars });
      return { text: r.text, truncated: r.truncated, parsedJson: true, jsonInvalid: false };
    } catch {
      const r = redactText(trimmed, o);
      return { text: r.text, truncated: r.truncated, parsedJson: false, jsonInvalid: true };
    }
  }
  const r = redactText(trimmed, o);
  return { text: r.text, truncated: r.truncated, parsedJson: false, jsonInvalid: false };
}

/** The non-empty lines (12+ chars) of an approved prompt, for echo masking. Bounded. */
export function promptLinesOf(prompt: string): string[] {
  return prompt.split(/\r?\n/).map((l) => l.trim()).filter((l) => l.length >= 12).slice(0, 64);
}
