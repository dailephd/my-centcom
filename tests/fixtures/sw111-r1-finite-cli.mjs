// Explicitly qualified test-only finite payload. No shell, model, network or supplied program text.
import {writeFileSync,mkdirSync} from 'node:fs';
import {join} from 'node:path';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const [mode]=process.argv.slice(2),emit=v=>process.stdout.write(JSON.stringify(v)+'\n');
const errors={auth:'401 Unauthorized: please log in again',tls:'TLS handshake or certificate validation failed',provider:'HTTP 400 invalid_request: model is not supported',rate:'429 Too Many Requests rate limit',sandbox:'Windows sandbox setup failed',reconnect:'Reconnecting... 3/5'};
if(Object.hasOwn(errors,mode)){process.stderr.write(errors[mode]+' Authorization: Bearer sw111secretcanary0123456789 key=sk-sw111secretcanary0123456789\n');process.exitCode=1;}
else switch(mode){
 case 'success':emit({status:'ok',value:'PRIVATE_CLI_SOURCE_CANARY',taskValidation:'NOT_VERIFIED'});break;
 case 'info':emit({status:'ok',argv:process.argv.slice(2),cwd:process.cwd(),environment:Object.keys(process.env).sort()});break;
 case 'invalid':process.stdout.write('{invalid');break;
 case 'abrupt':process.stdout.write('{');process.exitCode=3;break;
 case 'binary':process.stdout.write(Buffer.from([255,254,0,65]));break;
 case 'flood':{const block='x'.repeat(4096);for(let i=0;i<100;i++)process.stdout.write(block);break;}
 case 'stall':setTimeout(()=>emit({status:'late'}),20000);break;
 case 'action-stall':mkdirSync(join(process.cwd(),'.my-dev-kit'),{recursive:true});writeFileSync(join(process.cwd(),'.my-dev-kit','uncertain-marker.txt'),'effect\n',{flag:'a'});setTimeout(()=>emit({status:'late'}),20000);break;
 case 'tree':spawn(process.execPath,[fileURLToPath(import.meta.url),'child'],{detached:true,windowsHide:true,stdio:'ignore',env:process.env}).unref();setTimeout(()=>emit({status:'late'}),20000);break;
 case 'child':writeFileSync(join(process.env.TEMP,'sw111-r1-child.pid'),String(process.pid));setTimeout(()=>process.exit(0),20000);break;
 default:process.exitCode=64;
}
