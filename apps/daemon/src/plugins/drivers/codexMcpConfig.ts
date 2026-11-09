import { isAbsolute } from 'node:path';
import { CODEX_MCP_ONLY_MODEL as SELECTED_MODEL } from './codexModelCompatibility.js';
import { PROJECT_READ_CODEX_SERVER_ID, PROJECT_READ_ENV_CAPABILITY, PROJECT_READ_TOOLS, PROJECT_PROPOSE_TOOLS } from '@my-centcom/contracts';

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

/**
 * SW-075 MODEL-VISIBLE TOOL SURFACE (Codex 0.167.0, measured against the real pinned binary with the scripted endpoint; see the SW-075 report).
 *
 * This is a MODEL-VISIBLE restriction only: it removes tools from the list the model is offered. It does NOT revoke any operating-system permission of the Codex process.
 *
 * The model slug comes from the reviewed compatibility registry (codexModelCompatibility.ts) because the tool surface is a property of the model catalog entry, not only of the feature flags:
 * classic-tool-mode slugs honour the flags below, while code-mode slugs (gpt-5.6-*, gpt-6*) ship a JavaScript `exec` orchestration tool and collaboration/sub-agent tools that no feature flag removes;
 * those are reduced only by the reviewed, digest-pinned catalogue override. An unreviewed slug must never run this profile. SECURITY DOES NOT DEPEND ON THIS FILTERING ALONE: see the run-scoped project view.
 */
export { CODEX_MCP_ONLY_MODEL } from './codexModelCompatibility.js'; // SW-077: chosen by the reviewed compatibility registry, never pinned here
/** Feature flags turned OFF for the MCP-only profile: every built-in capability that reaches local resources, executes code, spawns agents or reaches the network. */
export const CODEX_MCP_ONLY_DISABLED_FEATURES = [
  'shell_tool', 'unified_exec', 'view_image', 'goals', 'multi_agent', 'multi_agent_v2', 'image_generation', 'apps', 'plugins', 'browser_use', 'browser_use_external',
  'computer_use', 'in_app_browser', 'tool_suggest', 'skill_search', 'code_mode', 'memories', 'sleep_tool', 'hooks',
] as const;

export function codexMcpOnlyToolSurfaceArgs(): string[] {
  return [
    '-c', `model=${toml(SELECTED_MODEL)}`,
    '-c', 'web_search="disabled"',
    // Built-in project READS that reach the model outside the MCP policy (measured, SW-075): AGENTS.md / AGENTS.override.md project documents and SKILL.md skill descriptions. Both are switched off.
    '-c', 'project_doc_max_bytes=0',
    '-c', 'skills={include_instructions=false}',
    // ONE inline table (2 argv entries): the bounded process host caps argv at 64 entries, and the argv cap is not weakened for this.
    '-c', `features={${CODEX_MCP_ONLY_DISABLED_FEATURES.map((f) => `${f}=false`).join(',')}}`,
  ];
}

export interface CodexProjectReadMcp { readonly nodeExecutable: string; readonly serverScript: string; /** the staged, digest-pinned MCP-only model catalogue (no apply_patch); see trustedAgentStaging.stageMcpOnlyModelCatalog */ readonly modelCatalog: string; /** SW-080: also enable the propose_change tool (only for a run holding a PROPOSE grant) */ readonly proposeTool?: boolean }

const CONTROL = /[\u0000-\u001f\u007f]/;
const toml = (v: string): string => JSON.stringify(v); // a JSON string is a valid TOML basic string for these (printable, escaped) values

export function codexProjectReadMcpArgs(c: CodexProjectReadMcp): string[] {
  for (const p of [c.nodeExecutable, c.serverScript, c.modelCatalog]) {
    if (typeof p !== 'string' || !isAbsolute(p) || CONTROL.test(p) || p.split(/[\\/]+/).includes('..')) throw new Error('CODEX_MCP_CONFIG_INVALID');
  }
  const id = `mcp_servers.${PROJECT_READ_CODEX_SERVER_ID}`;
  // SW-080: the proposal tool is offered ONLY when the trusted composition asks for it (the run holds a PROPOSE grant); the default surface is unchanged.
  const tools: readonly string[] = c.proposeTool === true ? [...PROJECT_READ_TOOLS, ...PROJECT_PROPOSE_TOOLS] : PROJECT_READ_TOOLS;
  const kv = (k: string, v: string): string[] => ['-c', `${k}=${v}`];
  return [
    ...codexMcpOnlyToolSurfaceArgs(),
    ...kv('model_catalog_json', toml(c.modelCatalog)),
    ...kv(`${id}.command`, toml(c.nodeExecutable)),
    ...kv(`${id}.args`, `[${toml("--preserve-symlinks")},${toml("--preserve-symlinks-main")},${toml(c.serverScript)}]`),
    ...kv(`${id}.env_vars`, `[${CODEX_MCP_FORWARDED_ENV.map(toml).join(',')}]`),
    ...kv(`${id}.enabled_tools`, `[${tools.map(toml).join(',')}]`),
    ...kv(`${id}.required`, 'true'),
    ...kv(`${id}.startup_timeout_sec`, '20'),
    ...kv(`${id}.tool_timeout_sec`, '30'),
    ...tools.flatMap((t) => kv(`${id}.tools.${t}.approval_mode`, '"approve"')),
  ];
}
