import type { FastifyInstance } from 'fastify';
import { GATEWAY_LIMITS, GatewayInputs, GatewayOutputs, GatewayResourceMetadataSchema } from '@my-centcom/contracts';
import { createGatewayServer, GatewayRpcSchema, GatewayProtocolParamsSchema, GATEWAY_PROTOCOLS, type GatewayDependencies } from '../mcp/gatewayServer.js';

/** Registered ONLY on the dedicated listener; no browser/operator routes. */
export function registerGatewayRoutes(app: FastifyInstance, deps: GatewayDependencies): void {
  const gateway = createGatewayServer(deps);
  app.addHook('onResponse',async(req,reply)=>{
    const body=req.body as {method?:unknown}|undefined;
    const known=['initialize','notifications/initialized','tools/list','tools/call','ping'];
    const kind=typeof body?.method==='string'&&known.includes(body.method)?body.method:'other';
    deps.diag?.info('DAEMON','mcp.http','MCP_HTTP_RESPONSE',{outcome:reply.statusCode<400?'OK':'REFUSED',meta:{kind,status:reply.statusCode,hasSession:typeof req.headers['mcp-session-id']==='string',hasProtocol:typeof req.headers['mcp-protocol-version']==='string',authPresent:typeof req.headers.authorization==='string'}});
  });
  const metadata = deps.resourceMetadata ? GatewayResourceMetadataSchema.parse(deps.resourceMetadata) : undefined;
  const metadataPaths = ['/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp'];
  const challenge = () => {
    const address=app.server.address();
    // The supported tunnel rewrites this private origin to its own discovery URL.
    // Never derive it from Host, Forwarded or X-Forwarded-* supplied by a caller.
    const url=address&&typeof address==='object'?`http://127.0.0.1:${address.port}/.well-known/oauth-protected-resource/mcp`:metadata?new URL('/.well-known/oauth-protected-resource/mcp',metadata.resource).href:'';
    return metadata?`Bearer resource_metadata="${url}", scope="${metadata.scopes_supported.join(' ')}"`:'Bearer';
  };
  if (metadata) for (const url of metadataPaths) app.get(url, async (_req, reply) => reply.header('cache-control','no-store').send(metadata));
  const rpcError = (code: number, id: string | number | null = null) => ({ jsonrpc: '2.0', id, error: { code, message: 'Gateway request refused' } });
  app.addHook('onClose', async () => gateway.clear());
  app.addHook('onRequest', async (req, reply) => {
    reply.header('cache-control', 'no-store');
    if (req.headers.origin !== undefined && !(deps.allowedOrigins ?? []).includes(req.headers.origin)) return reply.code(403).send(rpcError(-32001));
    // Refuse unsupported methods before Fastify attempts to parse a body.
    if (req.url.split('?')[0] === '/mcp' && req.method !== 'POST') {
      const bearer = req.headers.authorization?.startsWith('Bearer ') ? req.headers.authorization.slice(7) : undefined;
      let principal;
      try { principal = await gateway.authenticate(bearer); } catch { /* deny */ }
      if (!principal) return reply.code(401).header('www-authenticate',challenge()).send(rpcError(-32001));
      return reply.code(405).header('allow','POST').send(rpcError(-32600));
    }
  });
  app.setErrorHandler((err, _req, reply) => {
    const code = (err as { statusCode?: number }).statusCode;
    return reply.code(code === 413 ? 413 : code === 415 ? 415 : 400).send(rpcError(-32700));
  });
  app.setNotFoundHandler((_req, reply) => reply.code(404).send(rpcError(-32601)));
  app.route({ method: ['GET','POST','DELETE','PUT','PATCH','OPTIONS','HEAD'], url: '/mcp', handler: async (req, reply) => {
    const authorization = req.headers.authorization;
    const bearer = authorization?.startsWith('Bearer ') ? authorization.slice(7) : undefined;
    let p;
    try { p = await gateway.authenticate(bearer); } catch { /* no identity on storage failure */ }
    if (!p || !bearer) return reply.code(401).header('www-authenticate',challenge()).send(rpcError(-32001));
    if (req.method !== 'POST') return reply.code(405).header('allow','POST').send(rpcError(-32600));
    const accept = req.headers.accept ?? '';
    if (!accept.split(',').some(s => s.trim().split(';')[0] === 'application/json') || !accept.split(',').some(s => s.trim().split(';')[0] === 'text/event-stream')) return reply.code(406).send(rpcError(-32600));
    if (!req.headers['content-type']?.toLowerCase().startsWith('application/json')) return reply.code(415).send(rpcError(-32600));
    const parsed = GatewayRpcSchema.safeParse(req.body);
    if (!parsed.success) return reply.code(400).send(rpcError(-32600));
    const message = parsed.data;
    const versionHeader = req.headers['mcp-protocol-version'];
    if (versionHeader !== undefined && (typeof versionHeader !== 'string' || !GATEWAY_PROTOCOLS.includes(versionHeader as typeof GATEWAY_PROTOCOLS[number]))) return reply.code(400).send(rpcError(-32600, message.id));
    if (message.method === 'initialize') {
      if (message.id === undefined || req.headers['mcp-session-id']) return reply.code(400).send(rpcError(-32600, message.id));
      const initialized = gateway.initialize(message.params,p);
      if (!initialized) return reply.code(400).send(rpcError(-32602,message.id));
      return reply.header('mcp-session-id',initialized.id).send({ jsonrpc: '2.0', id: message.id, result: initialized.result });
    }
    const sessionHeader = req.headers['mcp-session-id'];
    const session = gateway.session(typeof sessionHeader === 'string' ? sessionHeader : undefined,p,typeof versionHeader === 'string' ? versionHeader : undefined);
    if (!session) return reply.code(sessionHeader ? 404 : 400).send(rpcError(-32000,message.id));
    if (message.method === 'notifications/initialized' && message.id === undefined) {
      if (!GatewayProtocolParamsSchema.safeParse(message.params === undefined ? {} : message.params).success) return reply.code(400).send(rpcError(-32602));
      session.initialized = true;
      return reply.code(202).send();
    }
    if (message.id === undefined) return reply.code(400).send(rpcError(-32600));
    if (!session.initialized && message.method !== 'ping') return reply.code(400).send(rpcError(-32000,message.id));
    const handled = await gateway.handle(message.method,message.params,p,bearer);
    let result: unknown = handled.result;
    if (!handled.error && message.method === 'tools/list') {
      // Compatibility-only wire metadata; the canonical policies and additive tool schemas remain authoritative.
      result = { tools: gateway.tools.map(tool => tool.securitySchemes ? { ...tool, _meta: { securitySchemes: tool.securitySchemes } } : tool) };
    }
    if (!handled.error && message.method === 'tools/call' && message.params && typeof message.params === 'object') {
      const invocation = message.params as { name?: unknown; arguments?: unknown };
      const operation = invocation.name;
      if ((operation === 'run_read' || operation === 'run_action' || operation === 'check_read_access') && GatewayInputs[operation].safeParse(invocation.arguments).success && result && typeof result === 'object') {
        const errorResult = result as { isError?: unknown; structuredContent?: unknown };
        const failure = GatewayOutputs[operation].safeParse(errorResult.structuredContent);
        const scope = operation !== 'run_action' ? 'centcom:run_read' : 'centcom:run_action';
        const configured = gateway.tools.find(tool => tool.name === operation)?.securitySchemes?.some(scheme => scheme.scopes.includes(scope));
        // The core has already committed its denial audit. Never turn a local grant refusal,
        // invalid payload, failed audit, unavailable capability or revoked identity into an OAuth upgrade.
        if (configured && errorResult.isError === true && failure.success && 'details' in failure.data && failure.data.details.reason === 'DENIED') {
          let fresh;
          try { fresh = await gateway.authenticate(bearer); } catch { /* retain the original refusal */ }
          if (fresh && fresh.principalId === p.principalId && fresh.epoch === p.epoch) {
            const present = fresh.scopes.includes(scope);
            const event = operation !== 'run_action' ? (present ? 'OAUTH_READ_SCOPE_PRESENT' : 'OAUTH_READ_SCOPE_REQUIRED') : (present ? 'OAUTH_ACTION_SCOPE_PRESENT' : 'OAUTH_ACTION_SCOPE_REQUIRED');
            deps.diag?.info('DAEMON','mcp.auth',event,{outcome:present?'OK':'REFUSED'});
            if (!present) result = { ...errorResult, _meta: { 'mcp/www_authenticate': [`Bearer error="insufficient_scope", error_description="Additional OAuth permission is required for this operation", scope="${scope}"`] } };
          }
        }
      }
    }
    const response = handled.error ? rpcError(handled.error,message.id) : { jsonrpc: '2.0', id: message.id, result };
    if (Buffer.byteLength(JSON.stringify(response)) > GATEWAY_LIMITS.responseBytes) return reply.code(500).send(rpcError(-32603,message.id));
    return reply.send(response);
  } });
}
