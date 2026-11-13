import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createDaemonApp} from '../../apps/daemon/dist/bootstrap/app.js';
import {createGatewayServer} from '../../apps/daemon/dist/transports/mcp/gatewayServer.js';
import {GatewayOutputs} from '../../packages/contracts/dist/index.js';
import {z} from 'zod';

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
