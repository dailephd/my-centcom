import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createDaemonApp} from '../../apps/daemon/dist/bootstrap/app.js';
import {createGatewayServer} from '../../apps/daemon/dist/transports/mcp/gatewayServer.js';
import {GatewayOutputs} from '../../packages/contracts/dist/index.js';
import {z} from 'zod';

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
 assert.equal((await server.handle('tools/list',{_meta:metadata},principal,'TEST_ONLY_SECRET')).result.tools.length,7);
 for(const secret of ['PRIVATE_PROGRESS','PRIVATE_METADATA','PRIVATE_EXTRA','TEST_ONLY_SECRET']){
  assert.ok(!JSON.stringify(events).includes(secret));assert.ok(!JSON.stringify(audits).includes(secret));
 }
});

test('MCP discovery advertises object output roots and preserves every strict success/error branch',()=>{
 const server=createGatewayServer({authority:{},ledger:{}});
 assert.equal(server.tools.length,7);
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
  const list=await post('tools/list',{_meta:{fixture:'PRIVATE_LIST_METADATA'}},session);assert.equal(list.statusCode,200);assert.equal(list.json().result.tools.length,7);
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
