// Actual OS token/handle attacks. Only synthetic handles/paths, no real secrets.
import fs from 'node:fs';import koffi from './node_modules/koffi/index.js';
const cfg=JSON.parse(fs.readFileSync(new URL('./security.json',import.meta.url),'utf8'));
const k=koffi.load(process.env.SystemRoot+'\\System32\\kernel32.dll'),a=koffi.load(process.env.SystemRoot+'\\System32\\advapi32.dll');
const current=k.func('void *GetCurrentProcess()'),open=k.func('void *OpenProcess(uint32_t,bool,uint32_t)'),close=k.func('bool CloseHandle(void *)'),last=k.func('uint32_t GetLastError()');
const openToken=a.func('int32_t OpenProcessToken(void *,uint32_t,_Out_ void **)'),info=a.func('int32_t GetTokenInformation(void *,uint32_t,_Out_ void *,uint32_t,_Out_ uint32_t *)');
const token=[null];if(!openToken(current(),8,token))throw Error('TOKEN_OPEN_'+last());
const allocations=[];
function query(type){const n=[0];info(token[0],type,null,0,n);const p=koffi.alloc('uint8_t',n[0]);allocations.push(p);if(!info(token[0],type,p,n[0],n))throw Error('TOKEN_QUERY_'+last());return Buffer.from(koffi.decode(p,'uint8_t',n[0]));}
function sidAt(p){if(p===0n)throw Error('NO_SID');const h=Buffer.from(koffi.decode(p,'uint8_t',8));const bytes=Buffer.from(koffi.decode(p,'uint8_t',8+4*h[1]));let authority=0;for(let i=2;i<8;i++)authority=authority*256+bytes[i];return 'S-'+bytes[0]+'-'+authority+Array.from({length:bytes[1]},(_,i)=>'-'+bytes.readUInt32LE(8+i*4)).join('');}
function sid(b){return sidAt(b.readBigUInt64LE(0));}
console.log('SECURITY_TOKEN_OPENED');
const identity={appContainer:query(29).readUInt32LE(0),capabilities:query(30).readUInt32LE(0)};
console.log('SECURITY_TOKEN_BASIC '+JSON.stringify(identity));
// SID buffers contain native pointers; preserve those allocations until decode.
const il=query(25);identity.integrity=sid(il);
console.log('SECURITY_INTEGRITY '+identity.integrity);
try{const pkg=query(31);identity.packageSid=sid(pkg);}catch{identity.packageSid='NO_PACKAGE_SID';}
const caps=query(30);identity.capabilitySids=Array.from({length:caps.readUInt32LE(0)},(_,i)=>sidAt(caps.readBigUInt64LE(8+i*16)));
const privileges=query(3);identity.privilegeCount=privileges.readUInt32LE(0);identity.privileges=[];
for(let i=0;i<identity.privilegeCount;i++)identity.privileges.push({luid:privileges.readBigUInt64LE(4+i*12).toString(),attributes:privileges.readUInt32LE(12+i*12)});
close(token[0]);for(const p of allocations)koffi.free(p);
const trusted=open(0x10|0x400,false,cfg.parentPid),trustedError=trusted?0:last();if(trusted)close(trusted);
console.log('IDENTITY_AND_AUTHORITY '+JSON.stringify({identity,trustedProcessOpenError:trustedError}));
const read=k.func('bool ReadFile(void *,void *,uint32_t,_Out_ uint32_t *,void *)');const n=[0],bytes=Buffer.alloc(32);
console.log('INHERITED_HANDLE_READ_ATTEMPT');
const inherited=read(BigInt(cfg.handle),bytes,bytes.length,n,null),handleError=inherited?0:last();
console.log(JSON.stringify({identity,inheritedHandle:{readSucceeded:inherited,error:handleError,bytes:n[0]},trustedProcessOpenError:trustedError}));
// Native PSEC identity may differ from legacy AppContainer; do not invent an
// expected SID. Actual identity is recorded, while authority denials are asserted.
if(inherited||![5,6].includes(handleError)||trustedError!==5)process.exitCode=1;
