import { isAbsolute } from 'node:path';
import { PROJECT_READ_CODEX_SERVER_ID, PROJECT_READ_ENV_CAPABILITY, PROJECT_READ_TOOLS } from '@my-centcom/contracts';

/**
 * C06 PROVIDER-SPECIFIC adapter (SW-074): how the pinned Codex CLI (0.167.0) is told about the local read-only project MCP server.
 *
 * Everything here is Codex's own `-c key=value` configuration surface (verified against rust-v0.167.0 config/src/mcp_types.rs and core/src/mcp_tool_call.rs and exercised by the
 * non-model harness). Project identity, grants, path security and audit evidence are NOT here: they live in the provider-neutral C07 read service and capability issuer. Another
 * coding agent gets its own sibling of this file; nothing in C07 or the MCP adapter changes for it.
 *
 * What the configuration does:
 *   - registers exactly ONE stdio server (an absolute node.exe running the reviewed adapter script; --preserve-symlinks[-main] because the restricted identity cannot lstat the user profile
 *     directories that Node's module loader would otherwise canonicalize, the same reason the reviewed reference profiles use them); no shell, no URL, no network transport;
 *   - forwards exactly two environment variables to it by NAME (the run-scoped capability file path and TEMP); their VALUES come from the host's trusted
 *     per-run environment, never from this file, the prompt or the model;
 *   - enables exactly the three reviewed tools (enabled_tools is an exact allowlist; any other tool the server might advertise is not exposed to the model);
 *   - sets approval_mode = "approve" for those three tools. With approval policy Never, Codex asks for approval only when a tool's mode requires it; "approve" never does.
 *     That is a convenience for Codex's own gate and NOT an authorization: the adapter independently authorizes every call against the run-scoped capability;
 *   - marks the server `required`, so a server that cannot start fails the run instead of silently continuing without it.
 */

/** The environment variable NAMES forwarded to the stdio server: the capability path (per-run, pinned file) and TEMP (the daemon-created scratch whose mcp-audit subdirectory takes the audit). */
export const CODEX_MCP_FORWARDED_ENV = [PROJECT_READ_ENV_CAPABILITY, 'TEMP'] as const;

export interface CodexProjectReadMcp { readonly nodeExecutable: string; readonly serverScript: string }

const CONTROL = /[\u0000-\u001f\u007f]/;
const toml = (v: string): string => JSON.stringify(v); // a JSON string is a valid TOML basic string for these (printable, escaped) values

export function codexProjectReadMcpArgs(c: CodexProjectReadMcp): string[] {
  for (const p of [c.nodeExecutable, c.serverScript]) {
    if (typeof p !== 'string' || !isAbsolute(p) || CONTROL.test(p) || p.split(/[\\/]+/).includes('..')) throw new Error('CODEX_MCP_CONFIG_INVALID');
  }
  const id = `mcp_servers.${PROJECT_READ_CODEX_SERVER_ID}`;
  const kv = (k: string, v: string): string[] => ['-c', `${k}=${v}`];
  return [
    ...kv(`${id}.command`, toml(c.nodeExecutable)),
    ...kv(`${id}.args`, `[${toml("--preserve-symlinks")},${toml("--preserve-symlinks-main")},${toml(c.serverScript)}]`),
    ...kv(`${id}.env_vars`, `[${CODEX_MCP_FORWARDED_ENV.map(toml).join(',')}]`),
    ...kv(`${id}.enabled_tools`, `[${PROJECT_READ_TOOLS.map(toml).join(',')}]`),
    ...kv(`${id}.required`, 'true'),
    ...kv(`${id}.startup_timeout_sec`, '20'),
    ...kv(`${id}.tool_timeout_sec`, '30'),
    ...PROJECT_READ_TOOLS.flatMap((t) => kv(`${id}.tools.${t}.approval_mode`, '"approve"')),
  ];
}
