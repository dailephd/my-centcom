import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createDaemonApp} from '../../apps/daemon/dist/bootstrap/app.js';
import {createGatewayServer} from '../../apps/daemon/dist/transports/mcp/gatewayServer.js';
import {GatewayOutputs} from '../../packages/contracts/dist/index.js';
import {z} from 'zod';

async function scopeProtocolFixture(executionEnabled=true){
 const principal={principalId:'remote.scope-fixture',epoch:0,expiresAt:Date.now()+120000,scopes:['centcom:catalog','centcom:read_documentation']};
 const state={localAllowed:false,authenticated:true,invalidateDuringAuthorization:false,failAudit:false,requests:0},events=[],audits=[];
 const execution={authorized:async(name,input,p)=>{if(state.invalidateDuringAuthorization)state.authenticated=false;return state.localAllowed&&p.scopes.includes(name==='run_read'?'centcom:run_read':'centcom:run_action');},request:async()=>{state.requests++;return {runId:'run.scope-fixture',state:'AWAITING_USER_APPROVAL',acceptedAt:new Date().toISOString(),replayed:false};}};
 const metadata={resource:'https://gateway.example.invalid/mcp',authorization_servers:['https://issuer.example.invalid'],scopes_supported:['centcom:catalog','centcom:read_documentation',...(executionEnabled?['centcom:run_read','centcom:run_action']:[])],bearer_methods_supported:['header']};
 const app=createDaemonApp({mode:'gateway',dependencies:{authority:{authenticateRemote:async()=>state.authenticated?principal:undefined,authorizeRemoteDisclosure:()=>false},ledger:{appendGatewayAudit(...args){if(state.failAudit)throw new Error('audit unavailable');audits.push(args);}},resourceMetadata:metadata,...(executionEnabled?{execution}:{}),diag:{info:(...args)=>events.push(args)}}});
 const headers={authorization:'Bearer TEST_ONLY_SECRET','content-type':'application/json',accept:'application/json, text/event-stream'};let session={},id=0;
 const post=(method,params)=>app.inject({method:'POST',url:'/mcp',headers:{...headers,...session},payload:{jsonrpc:'2.0',...(method.startsWith('notifications/')?{}:{id:++id}),method,params}});
 const init=await post('initialize',{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'scope-fixture',version:'1'}});assert.equal(init.statusCode,200);session={'mcp-session-id':init.headers['mcp-session-id'],'mcp-protocol-version':init.json().result.protocolVersion};assert.equal((await post('notifications/initialized',{})).statusCode,202);
 const args={schemaVersion:1,project_id:'project.scope-fixture',tool_id:'plugin.scope-fixture',operation_id:'op.finite',request_id:'req.scope-fixture',arguments:{query:'PRIVATE_READ_PAYLOAD'}};
 return {app,principal,state,events,audits,post,args};
}

test('OAuth policy metadata has the exact compatibility mirror at the real HTTP tools/list boundary',async()=>{
 const f=await scopeProtocolFixture();try{const list=await f.post('tools/list',{});assert.equal(list.statusCode,200);const tools=list.json().result.tools;assert.equal(tools.length,8);for(const t of tools)assert.deepEqual(t._meta?.securitySchemes,t.securitySchemes);assert.deepEqual(tools.find(t=>t.name==='run_read')._meta.securitySchemes,[{type:'oauth2',scopes:['centcom:run_read']}]);assert.deepEqual(tools.find(t=>t.name==='run_action')._meta.securitySchemes,[{type:'oauth2',scopes:['centcom:run_action']}]);}finally{await f.app.close();}
});

test('missing execution scope signals OAuth UI without granting local authority, bypassing audit or enabling unavailable execution',async()=>{
 const f=await scopeProtocolFixture();try{
  for(const [name,scope] of [['run_read','centcom:run_read'],['run_action','centcom:run_action']]){
   f.principal.scopes=['centcom:catalog','centcom:read_documentation'];f.state.localAllowed=false;
   let r=(await f.post('tools/call',{name,arguments:f.args})).json().result;assert.equal(r.isError,true);assert.equal(r.structuredContent.details.reason,'DENIED');
   const challenge=r._meta?.['mcp/www_authenticate'];assert.ok(Array.isArray(challenge));assert.equal(challenge.length,1);assert.match(challenge[0],/error="insufficient_scope"/);assert.match(challenge[0],/error_description="[^"]+"/);assert.ok(challenge[0].includes(`scope="${scope}"`));assert.equal(f.state.requests,0);assert.equal(f.audits.at(-1)[2],'DENY');
   f.principal.scopes.push(scope);r=(await f.post('tools/call',{name,arguments:f.args})).json().result;assert.equal(r.structuredContent.details.reason,'DENIED');assert.equal(r._meta,undefined,'local-grant refusal must not start an OAuth loop');
   f.state.localAllowed=true;r=(await f.post('tools/call',{name,arguments:f.args})).json().result;assert.equal(r.isError,false);assert.equal(r._meta,undefined);assert.equal(r.structuredContent.data.state,'AWAITING_USER_APPROVAL');f.state.requests=0;
  }
  f.principal.scopes=['centcom:catalog'];f.state.localAllowed=false;f.state.failAudit=true;
  let r=(await f.post('tools/call',{name:'run_action',arguments:f.args})).json().result;assert.equal(r.structuredContent.details.reason,'AUDIT_UNAVAILABLE');assert.equal(r._meta,undefined);assert.equal(f.state.requests,0);f.state.failAudit=false;
  r=(await f.post('tools/call',{name:'run_action',arguments:{...f.args,executable:'forbidden'}})).json().result;assert.equal(r._meta,undefined,'invalid requests cannot trigger a scope upgrade');assert.equal(f.state.requests,0);
  f.state.invalidateDuringAuthorization=true;r=(await f.post('tools/call',{name:'run_action',arguments:f.args})).json().result;assert.equal(r._meta,undefined,'a revoked or changed verified identity must not be relinked by scope presentation');assert.equal(f.state.requests,0);
  assert.ok(!JSON.stringify(f.events).includes('TEST_ONLY_SECRET'));assert.ok(!JSON.stringify(f.events).includes('PRIVATE_READ_PAYLOAD'));
 }finally{await f.app.close();}
 const disabled=await scopeProtocolFixture(false);try{const r=(await disabled.post('tools/call',{name:'run_action',arguments:disabled.args})).json().result;assert.equal(r.structuredContent.details.reason,'NOT_IMPLEMENTED');assert.equal(r._meta,undefined);}finally{await disabled.app.close();}
});

test('protocol metadata is inert and separate from strict tool arguments and disclosure grants',async()=>{
 const audits=[],events=[];
 const principal={principalId:'remote.fixture',epoch:0,expiresAt:Date.now()+60000,scopes:['centcom:catalog','centcom:read_documentation']};
 const server=createGatewayServer({authority:{async authenticateRemote(){return principal;},authorizeRemoteDisclosure(){return false;}},ledger:{appendGatewayAudit(...v){audits.push(v);}},diag:{info(){},warn(...v){events.push(v);}}});
 const metadata={progressToken:'PRIVATE_PROGRESS','example.test/context':{value:'PRIVATE_METADATA'}};
 const call=(name,args,extra={})=>server.handle('tools/call',{name,arguments:args,_meta:metadata,...extra},principal,'TEST_ONLY_SECRET');
 let response=await call('catalog',{schemaVersion:1,project_id:'project.sw107-read-fixture'});
 assert.equal(response.error,undefined);assert.equal(response.result.isError,false);assert.deepEqual(response.result.structuredContent.data.tools,[]);assert.equal(audits.length,1);
 response=await call('read_documentation',{schemaVersion:1,tool_id:'plugin.sw107-read-fixture'});
 assert.equal(response.result.structuredContent.details.reason,'DENIED');assert.equal(audits.at(-1)[2],'DENY');
 response=await call('catalog',{schemaVersion:1,_meta:metadata});assert.equal(response.result.structuredContent.details.reason,'INVALID_PAYLOAD');
 for(const value of [true,[],Object.fromEntries(Array.from({length:65},(_,i)=>['k'+i,{}]))])assert.equal((await call('catalog',{schemaVersion:1},{_meta:value})).error,-32602);
 assert.equal((await call('catalog',{schemaVersion:1},{unapproved:'PRIVATE_EXTRA'})).error,-32602);
 assert.equal((await server.handle('ping',{_meta:metadata},principal,'TEST_ONLY_SECRET')).error,undefined);
 assert.equal((await server.handle('tools/list',{_meta:metadata},principal,'TEST_ONLY_SECRET')).result.tools.length,8);
 for(const secret of ['PRIVATE_PROGRESS','PRIVATE_METADATA','PRIVATE_EXTRA','TEST_ONLY_SECRET']){
  assert.ok(!JSON.stringify(events).includes(secret));assert.ok(!JSON.stringify(audits).includes(secret));
 }
});

test('MCP discovery advertises object output roots and preserves every strict success/error branch',()=>{
 const server=createGatewayServer({authority:{},ledger:{}});
 assert.equal(server.tools.length,8);
 for(const tool of server.tools){
  assert.equal(tool.inputSchema.type,'object');
  assert.equal(tool.outputSchema.type,'object');
  const {type,...schema}=tool.outputSchema;
  assert.deepEqual(schema,z.toJSONSchema(GatewayOutputs[tool.name]));
  assert.ok(schema.anyOf.every(branch=>branch.type==='object'&&branch.additionalProperties===false));
 }
});

test('extensible client capabilities permit discovery without enabling client-requested server features',async()=>{
 const principal={principalId:'remote.fixture',epoch:0,expiresAt:Date.now()+60000};
 const app=createDaemonApp({mode:'gateway',dependencies:{authority:{async authenticateRemote(){return principal;}},ledger:{}}});
 const headers={authorization:'Bearer TEST_ONLY_SECRET','content-type':'application/json',accept:'application/json, text/event-stream'};
 const post=(method,params,extra={})=>app.inject({method:'POST',url:'/mcp',headers:{...headers,...extra},payload:{jsonrpc:'2.0',...(method.startsWith('notifications/')?{}:{id:1}),method,params}});
 const init=capabilities=>post('initialize',{protocolVersion:'2025-11-25',clientInfo:{name:'fixture',version:'1'},capabilities,_meta:{'example.test/client':{data:'PRIVATE_INIT_METADATA'}}});
 try{
  const r=await init({experimental:{fixture:{}},tasks:{list:{},cancel:{}},sampling:{context:{},tools:{}},'example.test/client':{feature:{enabled:true}}});
  assert.equal(r.statusCode,200,r.body);
  assert.deepEqual(r.json().result.capabilities,{tools:{listChanged:false}});
  const session={'mcp-session-id':r.headers['mcp-session-id'],'mcp-protocol-version':r.json().result.protocolVersion};
  assert.equal((await post('notifications/initialized',{_meta:{fixture:'PRIVATE_NOTIFICATION_METADATA'}},session)).statusCode,202);
  const list=await post('tools/list',{_meta:{fixture:'PRIVATE_LIST_METADATA'}},session);assert.equal(list.statusCode,200);assert.equal(list.json().result.tools.length,8);
  assert.equal((await post('tasks/list',{},session)).json().error.code,-32601);
  for(const capabilities of [{unknown:true},{unknown:[]},{sampling:{tools:true}},{roots:{listChanged:'yes'}},Object.fromEntries(Array.from({length:33},(_,i)=>['c'+i,{}]))]){
   assert.equal((await init(capabilities)).statusCode,400);
  }
 }finally{await app.close();}
});
test('protocol refusal diagnostics expose only fixed paths, methods, status and header-presence flags',async()=>{
 const events=[],diag={info:(...v)=>events.push(v),warn:(...v)=>events.push(v)};
 const principal={principalId:'remote.fixture',issuer:'https://issuer.example.test',subject:'PRIVATE_SUBJECT',audience:'https://resource.example.test',expiresAt:Date.now()+60000,epoch:0,revocationChecked:true,scopes:['centcom:catalog']};
 const authority={async authenticateRemote(_verifier,bearer){return bearer==='TEST_ONLY_SECRET'?principal:undefined;}};
 const app=createDaemonApp({mode:'gateway',dependencies:{authority,ledger:{},diag}});
 const headers={authorization:'Bearer TEST_ONLY_SECRET','content-type':'application/json',accept:'application/json, text/event-stream'};
 const post=payload=>app.inject({method:'POST',url:'/mcp',headers,payload});
 try{
  const params={protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'PRIVATE_NAME',version:'1',title:'PRIVATE_TITLE'}};
  let r=await post({jsonrpc:'2.0',id:1,method:'initialize',params});assert.equal(r.statusCode,400);
  assert.ok(events.some(e=>e[2]==='MCP_INITIALIZE_REFUSED'&&e[3].meta.reason.includes('clientInfo')));
  delete params.clientInfo.title;r=await post({jsonrpc:'2.0',id:2,method:'initialize',params});assert.equal(r.statusCode,200);
  r=await post({jsonrpc:'2.0',id:3,method:'tools/list'});assert.equal(r.statusCode,400);
  assert.ok(events.some(e=>e[2]==='MCP_HTTP_RESPONSE'&&e[3].meta.kind==='tools/list'&&e[3].meta.hasSession===false&&e[3].meta.status===400));
  for(const value of ['TEST_ONLY_SECRET','PRIVATE_SUBJECT','PRIVATE_NAME','PRIVATE_TITLE'])assert.ok(!JSON.stringify(events).includes(value));
 }finally{await app.close();}
});
