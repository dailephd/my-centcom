import type {GatewayExecutionPort} from '../../runs/remoteCliExecution.js';
import { randomBytes, createHash } from 'node:crypto';
import { z } from 'zod';
import { GatewayInputs, GatewayOutputs, GatewayFailureSchema, GATEWAY_LIMITS, type GatewayOperation, type GatewayCatalogEntry } from '@my-centcom/contracts';
import type { PairedAuthority } from '../../projects/pairedAuthority.js';
import type { RemotePrincipalContext, RemoteTokenVerifier } from '../../projects/remoteTokenVerifier.js';
import type { GatewayCatalog } from '../../plugins/registry/gatewayCatalog.js';
import type { SqliteLedger } from '../../storage/sqliteLedger.js';
import type { GatewayResourceMetadata } from '@my-centcom/contracts';
import type { DiagnosticLog } from '../../storage/diagnosticLog.js';

export const GATEWAY_PROTOCOLS = ['2025-11-25', '2025-06-18'] as const;
export interface GatewayDependencies {
  authority: PairedAuthority;
  execution?: GatewayExecutionPort;
  ledger: SqliteLedger;
  verifier?: RemoteTokenVerifier;
  catalog?: GatewayCatalog;
  now?: () => number;
  allowedOrigins?: readonly string[];
  resourceMetadata?: GatewayResourceMetadata;
  diag?: Pick<DiagnosticLog,'info'|'warn'>;
}
export const GatewayRpcSchema = z.strictObject({ jsonrpc: z.literal('2.0'), id: z.union([z.string().min(1).max(128), z.number().int().safe()]).optional(), method: z.string().min(1).max(128), params: z.unknown().optional() });
// Client capability names are explicitly extensible in MCP. These bounded,
// inert declarations never enable server features or bypass tool authorization.
const capabilityObject = z.record(z.string().min(1).max(128), z.unknown()).refine(v => Object.keys(v).length <= 32);
const clientCapabilities = z.object({
  roots: z.strictObject({ listChanged: z.boolean().optional() }).optional(),
  sampling: z.object({ context: capabilityObject.optional(), tools: capabilityObject.optional() }).catchall(capabilityObject).optional(),
  elicitation: z.object({ form: capabilityObject.optional(), url: capabilityObject.optional() }).catchall(capabilityObject).optional()
}).catchall(capabilityObject).refine(v => Object.keys(v).length <= 32 && Object.keys(v).every(k => k.length <= 128));
// Protocol metadata is untrusted, bounded and ignored; never merge it into arguments.
const protocolMetadata = z.record(z.string().min(1).max(256), z.unknown()).refine(v => Object.keys(v).length <= 64);
export const GatewayProtocolParamsSchema = z.strictObject({ _meta: protocolMetadata.optional() });
const initSchema = z.strictObject({ protocolVersion: z.string().min(1).max(32), capabilities: clientCapabilities, clientInfo: z.strictObject({ name: z.string().min(1).max(128), version: z.string().min(1).max(64) }), _meta: protocolMetadata.optional() });
const callSchema = z.strictObject({ name: z.enum(['catalog','read_documentation','check_read_access','run_read','run_action','get_run','read_result','cancel_run']), arguments: z.unknown(), _meta: protocolMetadata.optional() });
const empty = GatewayProtocolParamsSchema;
const hash = (v: unknown) => createHash('sha256').update(JSON.stringify(v)).digest('hex');
export function gatewayFailure(reason: z.infer<typeof GatewayFailureSchema>['details']['reason']) {
  const code = reason === 'INVALID_PAYLOAD' ? 'INVALID_PAYLOAD' : reason === 'DENIED' ? 'UNAUTHORIZED_PROJECT_OR_OPERATION' : reason === 'STALE' ? 'STALE_REQUEST_OR_SELECTION' : reason === 'BOUNDS' ? 'CONTENT_BOUNDS_OR_PATH_DENIAL' : ['NOT_IMPLEMENTED','CAPABILITY_UNAVAILABLE'].includes(reason) ? 'OFFLINE_OR_UNAVAILABLE_SERVICE' : 'INTERNAL_ERROR';
  return GatewayFailureSchema.parse({ schemaVersion: 1, errorCode: code, message: 'Gateway request refused', correlationId: `gw.${randomBytes(12).toString('hex')}`, timestamp: new Date().toISOString(), details: { reason } });
}

/** Protocol, authenticated disclosure and a bounded execution port; no shell or command construction. */
export function createGatewayServer(deps: GatewayDependencies) {
  const now = deps.now ?? Date.now;
  type Session = { principalId: string; epoch: number; expiresAt: number; protocol: string; initialized: boolean };
  const sessions = new Map<string, Session>();
  // MCP requires an object root even when the contract is a union of object results.
  const executionScopes=deps.resourceMetadata?.scopes_supported.filter(s=>s==='centcom:run_read'||s==='centcom:run_action')??[];
  const available=(name:string)=>!!deps.execution&&(!deps.resourceMetadata||((name==='run_read'||name==='check_read_access')?executionScopes.includes('centcom:run_read'):name==='run_action'?executionScopes.includes('centcom:run_action'):executionScopes.length>0));
  const tools = Object.keys(GatewayInputs).map(name => {
    const scopes=name==='check_read_access'?[['centcom:run_read']]:name==='catalog'?[['centcom:catalog']]:name==='read_documentation'?[['centcom:read_documentation']]:!available(name)?[['centcom:catalog']]:(name==='run_read'||name==='check_read_access')?[['centcom:run_read']]:name==='run_action'?[['centcom:run_action']]:executionScopes.map(s=>[s]);
    return {name,description:name==='check_read_access'?'Check current exact READ authorization without reserving or launching a run. Point-in-time only; NOT_ISOLATED.':name==='catalog'?'Read approved registered tool metadata. Registration does not enable execution.':name==='read_documentation'?'Read approved version-associated documentation as untrusted data.':available(name)?'Invoke an explicitly qualified, consented finite CLI operation or inspect its durable evidence. NOT_ISOLATED.':'Unavailable in this gateway phase. Invocation is refused.',inputSchema:z.toJSONSchema(GatewayInputs[name as GatewayOperation]),outputSchema:{...z.toJSONSchema(GatewayOutputs[name as GatewayOperation]),type:'object' as const},...(deps.resourceMetadata?{securitySchemes:scopes.map(s=>({type:'oauth2',scopes:s}))}:{}),annotations:{readOnlyHint:!['run_action','cancel_run'].includes(name),destructiveHint:['run_action','cancel_run'].includes(name),idempotentHint:true,openWorldHint:false}};
  });
  async function authenticate(bearer: string | undefined) { return deps.authority.authenticateRemote(deps.verifier, bearer); }
  async function invoke(name: GatewayOperation, raw: unknown, principal: RemotePrincipalContext, bearer: string) {
    const parsed = GatewayInputs[name].safeParse(raw);
    if(name==='check_read_access'){
      if(!parsed.success)return toolError('INVALID_PAYLOAD');
      if(!principal.scopes.includes('centcom:run_read'))return toolError('DENIED');
      if(!available(name)||!deps.execution?.checkReadAccess)return toolError('CAPABILITY_UNAVAILABLE');
      try{
        const input=GatewayInputs.check_read_access.parse(raw);
        const observe=async(p:RemotePrincipalContext)=>{
          const data=await deps.execution!.checkReadAccess!(input,p) as {ready:boolean;category:string;refusal?:string;expiresAt:string};
          const deadline=deps.authority.readAccessDisclosureDeadline(p,input.tool_id,input.project_id);
          if(!deadline){data.ready=false;data.category='DISCLOSURE';data.refusal='DISCLOSURE';data.expiresAt=new Date(now()).toISOString();}
          else{data.expiresAt=new Date(Math.min(Date.parse(data.expiresAt),deadline)).toISOString();if(data.ready&&Date.parse(data.expiresAt)-now()<30000){data.ready=false;data.category='NOT_READY_EXPIRING';data.refusal='NOT_READY_EXPIRING';}}
          return data;
        };
        await observe(principal);
        const fresh=await authenticate(bearer);
        if(!fresh||fresh.principalId!==principal.principalId||fresh.epoch!==principal.epoch||!fresh.scopes.includes('centcom:run_read'))return toolError('DENIED');
        const data=await observe(fresh),value=GatewayOutputs.check_read_access.parse({schemaVersion:1,correlationId:`gw.${randomBytes(12).toString('hex')}`,observedAt:new Date(now()).toISOString(),data,warnings:['NOT_ISOLATED'],truncated:false});
        try{deps.ledger.appendGatewayAudit(principal.principalId,name,data.ready?'ALLOW':'DENY',hash(value),new Date(now()).toISOString());}catch{return toolError('AUDIT_UNAVAILABLE');}
        return {content:[{type:'text',text:JSON.stringify(value)}],structuredContent:value,isError:false};
      }catch{return toolError('INTERNAL');}
    }

    let result: unknown;
    let reason: Parameters<typeof gatewayFailure>[0] | undefined;
    const disclosure = name === 'catalog' || name === 'read_documentation';
    let bindings: Array<{ toolId: string; projectId?: string }> = [];
    const check = (p: RemotePrincipalContext) => bindings.every(b => deps.authority.authorizeRemoteDisclosure(p, b.toolId, name as 'catalog' | 'read_documentation', b.projectId));
    try {
      if (!parsed.success) reason = 'INVALID_PAYLOAD';
      else if (!disclosure) {
        if(!deps.execution)reason='NOT_IMPLEMENTED';
        else if(!await deps.execution.authorized(name,parsed.data,principal))reason='DENIED';
        else {
          // Durable pre-effect audit is mandatory. A failed write cannot dispatch a process or cancellation.
          try{deps.ledger.appendGatewayAudit(principal.principalId,name,'ALLOW',hash({phase:'BEFORE_EFFECT',input:parsed.data}),new Date(now()).toISOString());}
          catch{return toolError('AUDIT_UNAVAILABLE');}
          const data=await deps.execution.request(name,parsed.data,principal);
          result={schemaVersion:1,correlationId:`gw.${randomBytes(12).toString('hex')}`,observedAt:new Date(now()).toISOString(),data,warnings:['NOT_ISOLATED'],truncated:!!(data&&typeof data==='object'&&'nextCursor' in data)};
        }
      }
      else if ('cursor' in parsed.data && parsed.data.cursor !== undefined) reason = 'CAPABILITY_UNAVAILABLE';
      else if (name === 'catalog') {
        const input = GatewayInputs.catalog.parse(parsed.data);
        if (!principal.scopes.includes('centcom:catalog')) reason = 'DENIED';
        else {
          const entries: GatewayCatalogEntry[] = [];
          for (const toolId of deps.catalog?.reviewedToolIds() ?? []) {
            if (!deps.authority.authorizeRemoteDisclosure(principal, toolId, 'catalog', input.project_id)) continue;
            const entry = await deps.catalog!.entry(toolId);
            if (entry) { entries.push(entry); bindings.push({ toolId, projectId: input.project_id }); }
            if (entries.length > (input.limit ?? 50)) break;
          }
          const truncated = entries.length > (input.limit ?? 50);
          result = { schemaVersion: 1, correlationId: `gw.${randomBytes(12).toString('hex')}`, observedAt: new Date(now()).toISOString(), data: { catalogRevision: hash(entries), tools: entries.slice(0, input.limit ?? 50) }, warnings: truncated ? ['NOT_ISOLATED','TRUNCATED'] : ['NOT_ISOLATED'], truncated };
        }
      } else {
        const input = GatewayInputs.read_documentation.parse(parsed.data);
        bindings = [{ toolId: input.tool_id }];
        if (!check(principal)) reason = 'DENIED';
        else {
          const doc = await deps.catalog?.documentation(input.tool_id, input.section);
          if (!doc) reason = 'CAPABILITY_UNAVAILABLE';
          else result = { schemaVersion: 1, correlationId: `gw.${randomBytes(12).toString('hex')}`, observedAt: new Date(now()).toISOString(), data: doc, warnings: ['UNTRUSTED_DOCUMENTATION','NOT_ISOLATED'], truncated: false };
        }
      }
      const fresh = await authenticate(bearer);
      if (!fresh || fresh.principalId !== principal.principalId || fresh.epoch !== principal.epoch || (disclosure ? !check(fresh) : !!deps.execution && !await deps.execution.authorized(name,parsed.data,fresh))) { result = undefined; reason = 'DENIED'; }
      if (result && !GatewayOutputs[name].safeParse(result).success) { result = undefined; reason = 'BOUNDS'; }
      const value = result ?? gatewayFailure(reason ?? 'INTERNAL');
      const envelope = { content: [{ type: 'text', text: JSON.stringify(value) }], structuredContent: value, isError: !result };
      // Account for JSON-RPC wrapper and duplicate text/structured representation.
      if (Buffer.byteLength(JSON.stringify(envelope)) > GATEWAY_LIMITS.responseBytes - 512) { result = undefined; reason = 'BOUNDS'; }
      try { deps.ledger.appendGatewayAudit(principal.principalId, name, result ? 'ALLOW' : 'DENY', hash(result ?? { reason }), new Date(now()).toISOString()); }
      catch { return toolError('AUDIT_UNAVAILABLE'); }
      if (result && (!fresh || (disclosure ? !check(fresh) : !deps.execution || !await deps.execution.authorized(name,parsed.data,fresh)))) return toolError('DENIED');
      return result ? envelope : toolError(reason ?? 'INTERNAL');
    } catch { return toolError('INTERNAL'); }
  }
  function toolError(reason: Parameters<typeof gatewayFailure>[0]) { const value = gatewayFailure(reason); return { content: [{ type: 'text', text: JSON.stringify(value) }], structuredContent: value, isError: true }; }
  return { authenticate, tools,
    initialize(params: unknown, p: RemotePrincipalContext) {
      const input = initSchema.safeParse(params);
      if (!input.success) {
        const fields=new Set(['protocolVersion','capabilities','clientInfo','name','version','roots','sampling','elicitation','form','url','listChanged']);
        const reason=input.error.issues.slice(0,4).map(i=>`${i.code} ${i.path.slice(0,2).map(p=>fields.has(String(p))?String(p):'other').join(' ')}`).join('; ');
        deps.diag?.warn('DAEMON','mcp.initialize','MCP_INITIALIZE_REFUSED',{outcome:'REFUSED',meta:{reason}});
        return undefined;
      }
      for (const [id,s] of sessions) if (s.expiresAt <= now()) sessions.delete(id);
      if (sessions.size >= 128) return undefined;
      const protocol = GATEWAY_PROTOCOLS.find(v => v === input.data.protocolVersion) ?? GATEWAY_PROTOCOLS[0];
      const id = randomBytes(24).toString('base64url');
      sessions.set(id, { principalId: p.principalId, epoch: p.epoch, expiresAt: Math.min(p.expiresAt,now()+600000), protocol, initialized: false });
      return { id, result: { protocolVersion: protocol, capabilities: { tools: { listChanged: false } }, serverInfo: { name: 'my-centcom-gateway', version: '1.0.0' } } };
    },
    session(id: string | undefined, p: RemotePrincipalContext, protocol: string | undefined) {
      const s = id ? sessions.get(id) : undefined;
      return s && s.expiresAt > now() && s.principalId === p.principalId && s.epoch === p.epoch && s.protocol === protocol ? s : undefined;
    },
    async handle(method: string, params: unknown, p: RemotePrincipalContext, bearer: string) {
      if (method === 'ping') return empty.safeParse(params ?? {}).success ? { result: {} } : { error: -32602 };
      if (method === 'tools/list') return empty.safeParse(params ?? {}).success ? { result: { tools } } : { error: -32602 };
      if (method !== 'tools/call') return { error: -32601 };
      const call = callSchema.safeParse(params);
      if (!call.success) {
        const fields=new Set(['name','arguments','_meta']);
        const reason=call.error.issues.slice(0,4).map(i=>`${i.code} ${fields.has(String(i.path[0]))?String(i.path[0]):'other'}`).join('; ');
        deps.diag?.warn('DAEMON','mcp.call','MCP_CALL_PARAMS_REFUSED',{outcome:'REFUSED',meta:{reason}});
        return { error: -32602 };
      }
      return { result: await invoke(call.data.name, call.data.arguments, p, bearer) };
    },
    clear: () => sessions.clear(),
  };
}
