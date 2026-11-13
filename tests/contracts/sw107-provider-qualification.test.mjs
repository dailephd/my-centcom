import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createOAuthTokenVerifier} from '../../apps/daemon/dist/projects/oauthTokenVerifier.js';

// Provider contract fixtures only; no live issuer or ChatGPT acceptance claim.
const config={issuer:'https://issuer.example.test',resource:'https://resource.example.test/mcp',discoveryUrl:'https://issuer.example.test/.well-known/openid-configuration',introspectionClientId:'fixture-confidential-client',introspectionSecretFile:'keys/oauth-introspection.dpapi'};
const metadata={issuer:config.issuer,authorization_endpoint:config.issuer+'/authorize',token_endpoint:config.issuer+'/token',introspection_endpoint:config.issuer+'/introspect',response_types_supported:['code'],code_challenge_methods_supported:['S256'],introspection_endpoint_auth_methods_supported:['client_secret_basic']};
const claims=()=>({active:true,iss:config.issuer,sub:'fixture-user',aud:[config.resource],exp:Math.floor(Date.now()/1000)+300,scope:'centcom:catalog centcom:read_documentation',token_type:'access_token'});
const json=value=>new Response(JSON.stringify(value),{headers:{'content-type':'application/json'}});
test('documented access_token introspection class works without accepting refresh/id/unknown token classes',async()=>{
 let current=claims();
 const {verifier}=await createOAuthTokenVerifier(config,'test-only-secret',async(url,request)=>{
  if(url===config.discoveryUrl)return json(metadata);
  assert.equal(url,metadata.introspection_endpoint);assert.equal(request.method,'POST');
  assert.equal(new URLSearchParams(request.body).get('token_type_hint'),'access_token');
  assert.ok(request.headers.authorization.startsWith('Basic '));return json(current);
 });
 const verify=()=>verifier.verify('test-only-token',{issuer:config.issuer,audience:config.resource,now:Date.now(),requiredScopes:['centcom:read_documentation'],signal:AbortSignal.timeout(2500)});
 for(const token_type of ['access_token','Bearer']){current={...claims(),token_type};assert.equal((await verify()).subject,'fixture-user');}
 for(const patch of [{token_type:'refresh_token'},{token_type:'id_token'},{token_type:'bearer'},{token_type:''},{token_type:undefined},{active:false},{iss:'https://foreign.example.test'},{aud:['project-default-audience']},{exp:0},{scope:'centcom:catalog'}]){
  current={...claims(),...patch};assert.equal(await verify(),undefined,JSON.stringify(patch));
 }
});
test('unqualified provider metadata cannot bypass discovery or endpoint-origin requirements',async()=>{
 for(const patch of [{introspection_endpoint:undefined},{code_challenge_methods_supported:undefined},{introspection_endpoint_auth_methods_supported:undefined},{authorization_endpoint:'https://application.example.test/authorize'}]){
  await assert.rejects(()=>createOAuthTokenVerifier(config,'test-only-secret',async()=>json({...metadata,...patch})),/OAUTH_CONFIGURATION_INVALID/);
 }
});
