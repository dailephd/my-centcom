import { createServer } from 'node:http';
import { createHash } from 'node:crypto';

/**
 * SW-074 NON-MODEL harness: a loopback-only scripted "Responses API" endpoint. It is NOT a model: it never reads the conversation to decide anything, it replays a fixed script
 * (one scripted tool call, then one scripted closing message). It lets the real Codex binary exercise its REAL tool-dispatch and MCP-approval code without any model call, any
 * credential or any outside network. Every request body Codex sends is recorded so the tests can read exactly what tool result the (scripted) model was handed.
 */
export async function startMockResponses(initial = {}) {
  let toolCalls = initial.toolCalls ?? []; let finalText = initial.finalText ?? 'scripted final answer';
  const requests = [];
  const responses = [];
  let turn = 0;
  let rejection = null; // SW-077: a deterministic PROVIDER-LEVEL rejection (no tokens, no tool use) reproducing the SW-076 failure
  const sse = (events) => events.map((e) => `event: ${e.type}\ndata: ${JSON.stringify(e)}\n\n`).join('');
  const usage = { input_tokens: 0, input_tokens_details: null, output_tokens: 0, output_tokens_details: null, total_tokens: 0 };

  /** Find how Codex exposes an MCP tool in the `tools` array of the request (name and optional namespace), never assuming the format. */
  const findTool = (body, tool) => {
    const walk = (tools, ns) => {
      for (const t of tools ?? []) {
        if (t.type === 'namespace' && Array.isArray(t.tools)) { const r = walk(t.tools, t.name); if (r) return r; }
        if ((t.type === 'function' || t.type === 'custom') && typeof t.name === 'string' && (t.name === tool || t.name.endsWith(`__${tool}`) || t.name.endsWith(tool))) return { name: t.name, namespace: ns, type: t.type };
      }
      return undefined;
    };
    // SW-075: with a catalogue model (supports_search_tool) MCP tools are DEFERRED: they are not in `tools`; they appear only in the `tool_search_output` items Codex returns after a tool_search call.
    const extra = (Array.isArray(body.input) ? body.input : []).flatMap((it) => (it && (it.type === 'tool_search_output' || it.type === 'additional_tools') && Array.isArray(it.tools) ? [it.tools] : []));
    return [body.tools, ...extra].map((ts) => walk(ts, undefined)).find(Boolean);
  };

  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      let body = {};
      try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { /* recorded as empty */ }
      requests.push({ method: req.method, url: req.url, body });
      if (req.method !== 'POST' || !/\/responses$/.test(req.url ?? '')) { res.writeHead(404).end(); return; }
      if (rejection) { res.writeHead(rejection.status, { 'content-type': 'application/json' }); res.end(JSON.stringify(rejection.body)); return; }
      const n = turn; turn += 1;
      res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
      const id = `resp_${n}`;
      const events = [{ type: 'response.created', response: { id } }];
      const call = toolCalls[n];
      if (call) {
        const callArguments = typeof call.arguments === 'function' ? call.arguments(body) : call.arguments ?? {};
        const found = call.rawName || call.toolSearch ? undefined : findTool(body, call.tool);
        // SW-075: `rawName` forces a call to a tool name that is NOT offered (an unexpected/unadvertised tool); `custom` emits a freeform custom_tool_call (e.g. apply_patch)
        const item = call.toolSearch
          ? { type: 'tool_search_call', call_id: `call_${n}`, execution: 'client', arguments: { query: String(call.toolSearch), limit: 8 } }
          : call.rawName
          ? { type: 'function_call', call_id: `call_${n}`, name: call.rawName, ...(call.rawNamespace ? { namespace: call.rawNamespace } : {}), arguments: JSON.stringify(callArguments) }
          : found?.type === 'custom'
            ? { type: 'custom_tool_call', call_id: `call_${n}`, name: found.name, input: String(call.input ?? '') }
            : found
          ? { type: 'function_call', call_id: `call_${n}`, name: found.name, ...(found.namespace ? { namespace: found.namespace } : {}), arguments: JSON.stringify(callArguments) }
            : { type: 'function_call', call_id: `call_${n}`, name: `mcp__${call.server ?? 'centcom_project'}__${call.tool}`, arguments: JSON.stringify(callArguments) };
        events.push({ type: 'response.output_item.done', item });
      } else {
        events.push({ type: 'response.output_item.done', item: { type: 'message', role: 'assistant', id: `msg_${n}`, content: [{ type: 'output_text', text: typeof finalText === 'function' ? finalText(requests.flatMap((r) => (Array.isArray(r.body.input) ? r.body.input : [])).filter((i) => i && (i.type === 'function_call_output' || i.type === 'custom_tool_call_output')).map((i) => (typeof i.output === 'string' ? i.output : JSON.stringify(i.output))).join(String.fromCharCode(10))) : finalText }] } });
      }
      events.push({ type: 'response.completed', response: { id, usage } });
      responses.push({ status: 200, events });
      res.end(sse(events));
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  return {
    /** Replaces the script and forgets earlier requests: one scripted conversation per run. `text` may be a function of the tool-output text the endpoint received (SW-075: a deterministic extractor, NOT a model; it lets the closing answer depend on what the tool actually returned). */
    setScript: (calls, text = 'scripted final answer') => { toolCalls = calls; finalText = text; turn = 0; requests.length = 0; responses.length = 0; },
    /** SW-077: every POST /responses is answered with this HTTP status/body (e.g. 400 {detail:"The 'X' model is not supported when using Codex with a ChatGPT account."}); null restores scripted behaviour. */
    setRejection: (r) => { rejection = r; requests.length = 0; turn = 0; },
    /** the model slug Codex put in each request: proves which model was asked for (and that no fallback model was tried). */
    requestedModels: () => requests.map((r) => r.body?.model ?? null),
    port, baseUrl: `http://127.0.0.1:${port}/v1`, requests, responses,
    /** All function_call_output items Codex sent back, i.e. exactly what the scripted model was shown as tool results. */
    toolOutputs: () => requests.flatMap((r) => (Array.isArray(r.body.input) ? r.body.input : [])).filter((i) => i && (i.type === 'function_call_output' || i.type === 'custom_tool_call_output')),
    /** SW-075: EVERY tool definition the model was offered in the first request (top-level `tools` and `additional_tools` input items), as {namespace,name,type,schemaSha256}. */
    toolInventory: () => { const out = []; const walk = (ts, ns) => { for (const t of ts ?? []) { if (t.type === 'namespace') walk(t.tools, t.name); else out.push({ namespace: ns ?? null, name: t.name ?? null, type: t.type, description: t.description ?? null, definitionSha256: createHash('sha256').update(JSON.stringify(t)).digest('hex'), parameters: t.parameters ?? t.format ?? null }); } }; const b = requests[0]?.body ?? {}; walk(b.tools); for (const it of Array.isArray(b.input) ? b.input : []) if (it && it.type === 'additional_tools') walk(it.tools); return out; },
    toolNames: () => { const names = []; const walk = (ts, ns) => { for (const t of ts ?? []) { if (t.type === 'namespace') walk(t.tools, t.name); else if (t.name) names.push(ns ? `${ns}/${t.name}` : t.name); } }; for (const r of requests) { walk(r.body.tools); for (const it of Array.isArray(r.body.input) ? r.body.input : []) if (it && (it.type === 'tool_search_output' || it.type === 'additional_tools')) walk(it.tools); } return [...new Set(names)]; },
    close: () => new Promise((r) => server.close(() => r())),
  };
}
