import fs from 'node:fs';import path from 'node:path';import {pathToFileURL} from 'node:url';
import {root,base,slot,launch,close} from './sw087MxcHarness.mjs';
const modules=path.join(root,'.switchyard-dev/tools/sw087/sdk/package/node_modules');
const koffi=(await import(pathToFileURL(path.join(modules,'koffi/index.js')).href)).default;
const kernel=koffi.load(process.env.SystemRoot+'\\System32\\kernel32.dll');
const SA=koffi.struct('SW087_SECURITY_ATTRIBUTES',{length:'uint32_t',descriptor:'void *',inherit:'int'});
const create=kernel.func('void *CreateFileW(str16,uint32_t,uint32_t,SW087_SECURITY_ATTRIBUTES *,uint32_t,uint32_t,void *)'),closeHandle=kernel.func('bool CloseHandle(void *)');
const s=slot('native-security'),secret=path.join(base,'inherited-handle-canary.txt');fs.writeFileSync(secret,'SYNTHETIC_HANDLE_CANARY');
const h=create(secret,0x80000000,7,{length:koffi.sizeof(SA),descriptor:null,inherit:1},3,0,null);if(!h||h===-1n)throw Error('CANARY_HANDLE_CREATE');
try{
 const flags=[0],getFlags=kernel.func('int32_t GetHandleInformation(void *,_Out_ uint32_t *)');
 const read=kernel.func('int32_t ReadFile(void *,_Out_ void *,uint32_t,_Out_ uint32_t *,void *)'),seek=kernel.func('uint32_t SetFilePointer(void *,int32_t,void *,uint32_t)');
 const bytes=Buffer.alloc(64),n=[0];
 if(!getFlags(h,flags)||!(flags[0]&1)||!read(h,bytes,bytes.length,n,null)||bytes.subarray(0,n[0]).toString()!=='SYNTHETIC_HANDLE_CANARY'||seek(h,0,null,0)!==0)throw Error('HANDLE_POSITIVE_CONTROL_FAILED');
 fs.cpSync(path.join(modules,'koffi'),path.join(s.source,'node_modules/koffi'),{recursive:true});fs.cpSync(path.join(modules,'@koromix/koffi-win32-x64'),path.join(s.source,'node_modules/@koromix/koffi-win32-x64'),{recursive:true});
 fs.copyFileSync(path.join(root,'tests/fixtures/sw087SecurityChild.mjs'),path.join(s.source,'security.mjs'));
 fs.writeFileSync(path.join(s.source,'security.json'),JSON.stringify({parentPid:process.pid,handle:h.toString()}));
 const result=await(await launch(s,'security.mjs')).promise;
 result.privilegedHandleControl={readExactSyntheticCanary:true,inheritable:true,positionReset:true};
 const line=result.stdout.split('\n').find(l=>l.startsWith('IDENTITY_AND_AUTHORITY '));
 result.security=line?JSON.parse(line.slice('IDENTITY_AND_AUTHORITY '.length)):null;
 const completed=result.stdout.split('\n').find(l=>l.startsWith('{"identity":'));
 const handle=completed?JSON.parse(completed).inheritedHandle:null;
 result.handleObservation=result.wait.exitCode===-1073741816&&result.stdout.trim().endsWith('INHERITED_HANDLE_READ_ATTEMPT')?'STATUS_INVALID_HANDLE_AT_READ':
  handle?.readSucceeded===false&&handle.bytes===0&&[5,6].includes(handle.error)?'READ_DENIED_WIN32_'+handle.error:'NOT_ESTABLISHED';
 result.accepted=result.security?.trustedProcessOpenError===5&&result.handleObservation!=='NOT_ESTABLISHED';
 fs.writeFileSync(path.join(base,'security-results.json'),JSON.stringify(result,null,2));console.log(JSON.stringify(result,null,2));if(!result.accepted)process.exitCode=1;
}finally{closeHandle(h);close();}
