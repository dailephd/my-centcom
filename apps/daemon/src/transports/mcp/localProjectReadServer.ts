import { createProjectReadService, PR_LIMITS, PR_TOOLS, type PrService } from '../../context/projectReadService.js';
import { validateProposal, CP_LIMITS } from '../../context/changeProposal.js';
import { createProposalRecorder } from '../../context/proposalRecorder.js';

/**
 * SW-074 LOCAL PROJECT-READ MCP ADAPTER (stdio). This is NOT the optional ChatGPT-facing gateway (C10/M12): it opens no port, serves no remote client and is started only as a
 * child of a coding-agent CLI by trusted configuration. It is an ADAPTER: every tools/call is passed to the C07 read service, which independently authorizes it against the
 * run-scoped capability. A valid connection, an "auto-approved" tool annotation or a well-formed request confers nothing by itself.
 *
 * Transport: newline-delimited JSON-RPC 2.0 on stdin/stdout (MCP stdio). Bounded: one line is at most PR_LIMITS-derived 64 KiB; batches, binary framing and unknown methods are
 * refused; stdout carries protocol messages only. Exposed surface: initialize, notifications/initialized, ping, tools/list, tools/call for exactly three read-only tools.
 * No resources, prompts, sampling, logging, roots, completion, command execution, write or network tool exists in this process.
 */

export const MCP_SERVER_NAME = 'centcom-project-read';
export const MCP_SERVER_VERSION = '1.0.0';
export const MCP_SUPPORTED_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'] as const;
export const MCP_MAX_LINE_BYTES = 65_536;

const PATH_PROP = { type: 'string', minLength: 1, maxLength: PR_LIMITS.maxPathChars, description: 'Project-relative path using forward slashes. Never absolute, never containing "..".' };
const ANNOT = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };

export const MCP_TOOL_DEFINITIONS = Object.freeze([
  {
    name: 'list_project_entries', title: 'List project entries',
    description: 'List the files and directories directly inside one directory of the approved project. Read-only. Entries the project policy withholds (credentials, Git internals, private directories, links) are omitted.',
    inputSchema: { type: 'object', additionalProperties: false, properties: { path: { ...PATH_PROP, description: 'Project-relative directory; omit for the project root.' }, limit: { type: 'integer', minimum: 1, maximum: PR_LIMITS.maxListEntries } } },
    annotations: { title: 'List project entries', ...ANNOT },
  },
  {
    name: 'read_project_text', title: 'Read project text',
    description: 'Read UTF-8 text from one regular file of the approved project. Read-only and size-bounded; returns the SHA-256 of the whole file and of the returned range. Binary or non-UTF-8 files are refused.',
    inputSchema: { type: 'object', additionalProperties: false, required: ['path'], properties: { path: PATH_PROP, offset: { type: 'integer', minimum: 0, maximum: PR_LIMITS.maxFileBytes, description: 'Byte offset; must be on a character boundary.' }, max_bytes: { type: 'integer', minimum: 1, maximum: PR_LIMITS.maxReadBytes } } },
    annotations: { title: 'Read project text', ...ANNOT },
  },
  {
    name: 'get_project_file_metadata', title: 'Get project file metadata',
    description: 'Return size, SHA-256 digest, file identity and modification time of one regular file of the approved project, without its content. Read-only.',
    inputSchema: { type: 'object', additionalProperties: false, required: ['path'], properties: { path: PATH_PROP } },
    annotations: { title: 'Get project file metadata', ...ANNOT },
  },
]);

/** SW-080: listed ONLY when the run's capability carries it (a PROPOSE grant authorized it). It records data; it can neither modify the project nor run anything. */
export const MCP_PROPOSE_TOOL_DEFINITION = Object.freeze({
  name: 'propose_change', title: 'Propose a change',
  description: 'Submit ONE proposed code change for human review. The project is NOT modified. Each operation names a project-relative path; modify, delete and rename must carry the SHA-256 of the file as you last read it (get_project_file_metadata). Operations: create (path, content), modify (path, preimageSha256, content = the complete new file text), delete (path, preimageSha256), rename (path, to, preimageSha256). Files under tests/ and executable configuration such as package.json cannot be proposed.',
  inputSchema: { type: 'object', additionalProperties: false, required: ['summary', 'operations'], properties: {
    summary: { type: 'string', minLength: 1, maxLength: CP_LIMITS.maxSummaryChars },
    operations: { type: 'array', minItems: 1, maxItems: CP_LIMITS.maxOperations, items: { type: 'object', required: ['op', 'path'], properties: { op: { enum: ['create', 'modify', 'delete', 'rename'] }, path: PATH_PROP, to: PATH_PROP,
      preimageSha256: { type: 'string', pattern: '^[a-f0-9]{64}$' }, content: { type: 'string', maxLength: CP_LIMITS.maxFileContentBytes } } } } } },
  annotations: { title: 'Propose a change', readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
});

type Id = string | number | null;
type Out = (msg: unknown) => void;

const errorOf = (id: Id, code: number, message: string): unknown => ({ jsonrpc: '2.0', id, error: { code, message } });

export interface McpAdapter { handleLine(line: string): void; close(): void }

/** Pure protocol adapter over an injected read service and an injected output sink (the entry point wires stdin/stdout). */
export function createMcpAdapter(service: PrService, out: Out): McpAdapter {
  let initialized = false;
  let stopped = false;

  function handle(msg: unknown): void {
    if (Array.isArray(msg)) return out(errorOf(null, -32600, 'batch requests are not supported'));
    if (msg === null || typeof msg !== 'object') return out(errorOf(null, -32600, 'invalid request'));
    const m = msg as Record<string, unknown>;
    const hasId = Object.prototype.hasOwnProperty.call(m, 'id');
    const id = m.id;
    if (m.jsonrpc !== '2.0' || typeof m.method !== 'string') return out(errorOf(hasId && (typeof id === 'string' || typeof id === 'number') ? id : null, -32600, 'invalid request'));
    if (hasId && typeof id !== 'string' && typeof id !== 'number') return out(errorOf(null, -32600, 'invalid request id'));
    const isRequest = hasId;
    const method = m.method;
    const params = m.params;
    if (params !== undefined && (params === null || typeof params !== 'object' || Array.isArray(params))) return isRequest ? out(errorOf(id as Id, -32602, 'invalid params')) : undefined;
    const p = (params ?? {}) as Record<string, unknown>;

    if (!isRequest) { if (method === 'notifications/initialized') initialized = true; return; } // every other notification is ignored, never answered
    switch (method) {
      case 'initialize': {
        const v = p.protocolVersion;
        if (typeof v !== 'string') return out(errorOf(id as Id, -32602, 'protocolVersion is required'));
        const chosen = (MCP_SUPPORTED_VERSIONS as readonly string[]).includes(v) ? v : MCP_SUPPORTED_VERSIONS[0];
        return out({ jsonrpc: '2.0', id, result: { protocolVersion: chosen, capabilities: { tools: { listChanged: false } }, serverInfo: { name: MCP_SERVER_NAME, version: MCP_SERVER_VERSION } } });
      }
      case 'ping': return out({ jsonrpc: '2.0', id, result: {} });
      case 'tools/list':
        return out({ jsonrpc: '2.0', id, result: { tools: service.tools.includes('propose_change') ? [...MCP_TOOL_DEFINITIONS, MCP_PROPOSE_TOOL_DEFINITION] : MCP_TOOL_DEFINITIONS } });
      case 'tools/call': {
        if (typeof p.name !== 'string') return out(errorOf(id as Id, -32602, 'tool name is required'));
        const args = p.arguments === undefined ? {} : p.arguments;
        const r = service.call(p.name, args);
        if (!r.ok && r.code === 'TOOL_UNKNOWN') return out(errorOf(id as Id, -32602, 'unknown tool'));
        const body = r.ok ? r.value : { error: { code: r.code, message: r.message } };
        const text = JSON.stringify(body);
        return out({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text }], ...(r.ok ? { structuredContent: body } : {}), isError: !r.ok } });
      }
      default:
        return out(errorOf(id as Id, -32601, 'method not found'));
    }
  }

  return {
    handleLine(line: string): void {
      if (stopped) return;
      if (Buffer.byteLength(line, 'utf8') > MCP_MAX_LINE_BYTES) return out(errorOf(null, -32600, 'message too large'));
      if (line.trim().length === 0) return;
      let msg: unknown;
      try { msg = JSON.parse(line); } catch { return out(errorOf(null, -32700, 'parse error')); }
      try { handle(msg); } catch { out(errorOf(null, -32603, 'internal error')); }
    },
    close(): void { if (!stopped) { stopped = true; try { service.stop(); } catch { /* best-effort */ } } },
  };
}

/** Bounded newline framing: a line over the cap is discarded WITHOUT being buffered and reported once. */
export function createLineSplitter(max: number, onLine: (line: string) => void, onOversize: () => void): { push(chunk: Buffer): void; end(): void } {
  let parts: Buffer[] = []; let size = 0; let discarding = false;
  const emit = (): void => { const b = Buffer.concat(parts, size); parts = []; size = 0; try { onLine(new TextDecoder('utf-8', { fatal: false }).decode(b)); } catch { /* handled by adapter */ } };
  return {
    push(chunk: Buffer): void {
      let start = 0;
      for (;;) {
        const nl = chunk.indexOf(0x0a, start);
        const end = nl < 0 ? chunk.length : nl;
        if (!discarding) {
          size += end - start;
          if (size > max) { discarding = true; parts = []; size = 0; onOversize(); } else if (end > start) parts.push(chunk.subarray(start, end));
        }
        if (nl < 0) return;
        if (discarding) discarding = false; else emit();
        start = nl + 1;
      }
    },
    end(): void { if (!discarding && size > 0) emit(); },
  };
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------
// Entry point (only when executed, never when imported by tests).
// Configuration comes from the TRUSTED launcher's environment, never from the protocol:
//   CENTCOM_PROJECT_READ_CAPABILITY  absolute path of the run-scoped capability descriptor (host-pinned file)
//   TEMP (or CENTCOM_PROJECT_READ_AUDIT_DIR, test override) the audit directory is <TEMP>/mcp-audit, created by the daemon; <capabilityId>.audit.jsonl is appended there
//   CENTCOM_PROJECT_READ_RUN / _PROJECT  optional expected bindings, rejected on mismatch
// ---------------------------------------------------------------------------------------------------------------------------------------------------
async function main(): Promise<void> {
  const capabilityPath = process.env.CENTCOM_PROJECT_READ_CAPABILITY;
  if (!capabilityPath) { process.stderr.write('centcom-project-read: capability missing\n'); process.exit(2); }
  const { readFileSync } = await import('node:fs');
  const { join } = await import('node:path');
  let auditPath: string | undefined;
  const temp = process.env.TEMP ?? process.env.TMP;
  const dir = process.env.CENTCOM_PROJECT_READ_AUDIT_DIR ?? (temp ? join(temp, 'mcp-audit') : undefined);
  try {
    const c = JSON.parse(readFileSync(capabilityPath, 'utf8')) as { capabilityId?: string; auditRequired?: unknown };
    if (dir && typeof c.capabilityId === 'string' && /^cap\.[A-Za-z0-9_-]{16,64}$/.test(c.capabilityId)) auditPath = join(dir, `${c.capabilityId}.audit.jsonl`);
  } catch { /* the service refuses an unreadable capability below */ }
  const expect: { runId?: string; projectId?: string } = {};
  if (process.env.CENTCOM_PROJECT_READ_RUN) expect.runId = process.env.CENTCOM_PROJECT_READ_RUN;
  if (process.env.CENTCOM_PROJECT_READ_PROJECT) expect.projectId = process.env.CENTCOM_PROJECT_READ_PROJECT;
  const proposeDir = temp ? join(temp, 'mcp-proposals') : undefined;
  const svc = createProjectReadService({ capabilityPath, ...(auditPath ? { auditPath } : {}), expect,
    ...(proposeDir ? { propose: { record: createProposalRecorder(proposeDir), validate: (input: unknown, root: string) => { const r = validateProposal(input, { root }); return r.ok ? { ok: true as const, canonicalJson: r.canonicalJson, digest: r.digest, effect: r.effect } : { ok: false as const, code: String(r.code), message: r.message }; } } } : {}) });
  if (!svc.ok) { process.stderr.write(`centcom-project-read: refused to start (${svc.code})\n`); process.exit(2); }
  const adapter = createMcpAdapter(svc.value, (m) => { process.stdout.write(JSON.stringify(m) + '\n'); });
  const split = createLineSplitter(MCP_MAX_LINE_BYTES, (l) => adapter.handleLine(l), () => process.stdout.write(JSON.stringify(errorOf(null, -32600, 'message too large')) + '\n'));
  process.stdin.on('data', (c: Buffer) => split.push(c));
  process.stdin.on('end', () => { split.end(); adapter.close(); process.exit(0); });
  process.stdin.on('error', () => { adapter.close(); process.exit(0); });
  process.on('SIGTERM', () => { adapter.close(); process.exit(0); });
}

const entry = process.argv[1] ?? '';
if (/localProjectReadServer\.m?js$/i.test(entry.replace(/\\/g, '/'))) void main();
void PR_TOOLS;
