import { createServer } from 'node:http';

/**
 * SW-074 NON-MODEL harness: a loopback-only scripted "Responses API" endpoint. It is NOT a model: it never reads the conversation to decide anything, it replays a fixed script
 * (one scripted tool call, then one scripted closing message). It lets the real Codex binary exercise its REAL tool-dispatch and MCP-approval code without any model call, any
 * credential or any outside network. Every request body Codex sends is recorded so the tests can read exactly what tool result the (scripted) model was handed.
 */
export async function startMockResponses(initial = {}) {
  let toolCalls = initial.toolCalls ?? []; let finalText = initial.finalText ?? 'scripted final answer';
  const requests = [];
  let turn = 0;
  const sse = (events) => events.map((e) => `event: ${e.type}\ndata: ${JSON.stringify(e)}\n\n`).join('');
  const usage = { input_tokens: 0, input_tokens_details: null, output_tokens: 0, output_tokens_details: null, total_tokens: 0 };

  /** Find how Codex exposes an MCP tool in the `tools` array of the request (name and optional namespace), never assuming the format. */
  const findTool = (body, tool) => {
    const walk = (tools, ns) => {
      for (const t of tools ?? []) {
        if (t.type === 'namespace' && Array.isArray(t.tools)) { const r = walk(t.tools, t.name); if (r) return r; }
        if ((t.type === 'function') && typeof t.name === 'string' && (t.name === tool || t.name.endsWith(`__${tool}`) || t.name.endsWith(tool))) return { name: t.name, namespace: ns };
      }
      return undefined;
    };
    return walk(body.tools, undefined);
  };

  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      let body = {};
      try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { /* recorded as empty */ }
      requests.push({ method: req.method, url: req.url, body });
      if (req.method !== 'POST' || !/\/responses$/.test(req.url ?? '')) { res.writeHead(404).end(); return; }
      const n = turn; turn += 1;
      res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
      const id = `resp_${n}`;
      const events = [{ type: 'response.created', response: { id } }];
      const call = toolCalls[n];
      if (call) {
        const found = findTool(body, call.tool);
        const item = found
          ? { type: 'function_call', call_id: `call_${n}`, name: found.name, ...(found.namespace ? { namespace: found.namespace } : {}), arguments: JSON.stringify(call.arguments ?? {}) }
          : { type: 'function_call', call_id: `call_${n}`, name: `mcp__${call.server ?? 'centcom_project'}__${call.tool}`, arguments: JSON.stringify(call.arguments ?? {}) };
        events.push({ type: 'response.output_item.done', item });
      } else {
        events.push({ type: 'response.output_item.done', item: { type: 'message', role: 'assistant', id: `msg_${n}`, content: [{ type: 'output_text', text: finalText }] } });
      }
      events.push({ type: 'response.completed', response: { id, usage } });
      res.end(sse(events));
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  return {
    /** Replaces the script and forgets earlier requests: one scripted conversation per run. */
    setScript: (calls, text = 'scripted final answer') => { toolCalls = calls; finalText = text; turn = 0; requests.length = 0; },
    port, baseUrl: `http://127.0.0.1:${port}/v1`, requests,
    /** All function_call_output items Codex sent back, i.e. exactly what the scripted model was shown as tool results. */
    toolOutputs: () => requests.flatMap((r) => (Array.isArray(r.body.input) ? r.body.input : [])).filter((i) => i && i.type === 'function_call_output'),
    toolNames: () => { const names = []; const walk = (ts, ns) => { for (const t of ts ?? []) { if (t.type === 'namespace') walk(t.tools, t.name); else if (t.name) names.push(ns ? `${ns}/${t.name}` : t.name); } }; for (const r of requests) walk(r.body.tools); return [...new Set(names)]; },
    close: () => new Promise((r) => server.close(() => r())),
  };
}
