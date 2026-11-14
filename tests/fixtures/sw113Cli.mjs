import {createHash} from 'node:crypto';
import {readdirSync,readFileSync,lstatSync,realpathSync,mkdirSync,writeFileSync} from 'node:fs';
import {join,resolve,dirname} from 'node:path';
import {execFileSync} from 'node:child_process';
import {SqliteLedger,sha256Hex} from '../../apps/daemon/dist/storage/sqliteLedger.js';
import {createVerifiedCapabilityRegistry} from '../../apps/daemon/dist/plugins/registry/verifiedCapabilityRegistry.js';
import {findGit} from '../../apps/daemon/dist/runtime/provisionedExecution.js';

export const hash=v=>createHash('sha256').update(v).digest('hex');
export const origin='chrome-extension://'+'b'.repeat(32),local='prin.sw113',tool='plugin.git-read',project='project.sw113';
export const environment={GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'NUL',GIT_ATTR_NOSYSTEM:'1',GIT_TERMINAL_PROMPT:'0'};
export function facts(path){path=realpathSync.native(path);const st=lstatSync(path,{bigint:true});return {linkCount:Number(st.nlink),path,sha256:hash(readFileSync(path)),fileId:`${st.dev}:${st.ino}`,bytes:Number(st.size)};}
export function seed(base){
  mkdirSync(base,{recursive:true});const root=join(base,'repo');mkdirSync(join(root,'src'),{recursive:true});
  writeFileSync(join(root,'src','hello.txt'),'approved disposable Git fixture\n');
  const git=findGit();execFileSync(git,['init','-q',root],{windowsHide:true,shell:false,env:{...environment,SystemRoot:process.env.SystemRoot,TEMP:base,TMP:base}});
  for(const args of [['add','src'],['-c','core.hooksPath=NUL','-c','user.name=SW113 fixture','-c','user.email=sw113@example.invalid','-c','commit.gpgsign=false','commit','-q','-m','disposable acceptance baseline']])execFileSync(git,args,{cwd:root,windowsHide:true,shell:false,env:{...environment,SystemRoot:process.env.SystemRoot,TEMP:base,TMP:base}});
  const ledger=new SqliteLedger(join(base,'ledger.db'));ledger.insertProject(project,realpathSync.native(root),new Date().toISOString());
  ledger.insertChallenge('chal.sw113',origin,sha256Hex('fixture-code'),new Date(Date.now()+600000).toISOString());
  if(ledger.redeemPairing({challengeId:'chal.sw113',origin,codeSha256:sha256Hex('fixture-code'),nowMs:Date.now(),principalId:local,tokenSha256:sha256Hex('fixture-bearer'),tokenExpiresAtIso:new Date(Date.now()+3600000).toISOString()})!=='OK')throw new Error('SEED_REFUSED');
  return {ledger,root:realpathSync.native(root),git,headers:{origin,authorization:'Bearer fixture-bearer'}};
}
/** Reviewed operation data derived from installed 2.55.0.windows.5 documentation, never a driver. */
export async function gitPolicy(root,git){
  const install=dirname(dirname(git)),bin=join(install,'mingw64','bin'),executable=join(bin,'git.exe');
  const version=execFileSync(executable,['--version'],{windowsHide:true,encoding:'utf8',env:{...environment,SystemRoot:process.env.SystemRoot}}).trim().replace(/^git version /,'');
  if(version!=='2.55.0.windows.5')throw new Error('UNREVIEWED_INSTALLED_VERSION');
  const common=['--no-optional-locks','-c','core.fsmonitor=false','-c','core.untrackedCache=false','-c','core.hooksPath=NUL','-c','credential.helper=','-c','core.excludesFile=NUL','-c','core.attributesFile=NUL'];
  const signatures={version:['--version'],status:['status','--porcelain=v1','--untracked-files=no','--ignore-submodules=all'],root:['rev-parse','--show-toplevel']};
  const patterns={version:'^git version 2\\.55\\.0\\.windows\\.5\\r?\\n$',status:'^(?:[ MARCUDT?!]{2} [^\\x00-\\x1f\\x7f]+\\r?\\n)*$',root:'^(?:[A-Za-z]:/|/)[^\\r\\n]+\\r?\\n$'};
  const operations=Object.fromEntries(Object.entries(signatures).map(([name,args])=>['op.git.'+name,{
    id:'op.git.'+name,name,description:'Reviewed finite READ; no supplied flags, hooks, credentials or network',effectClass:'read',
    inputSchema:{type:'object',additionalProperties:false,properties:{},required:[]},
    outputSchema:{type:'string',maxLength:8192,pattern:patterns[name],description:'Bounded UTF-8 text; process completion is not task correctness'},
    executablePolicy:{executable:'git.exe',args:[...common,...args],allowShell:false,windowsHide:true,stdio:['ignore','pipe','pipe']},
    timeoutMs:15000,outputBounds:{maxOutputBytes:16384,maxLineCount:200},projectCwdRequired:true,
  }]));
  const manifest={schemaVersion:1,id:tool,kind:'command',name:'Git READ',version,description:'Installed Git: fixed version, bounded status, approved repository identity',state:'registered',operations};
  const docsRoot=join(install,'mingw64','share','doc','git-doc'),codeInputPaths=[executable,...['git.adoc','git-status.adoc','git-rev-parse.adoc','git-config.html'].map(f=>join(docsRoot,f))];
  const registry=createVerifiedCapabilityRegistry(),p=await registry.register({manifestJson:JSON.stringify(manifest),executablePath:executable,codeInputPaths});
  const files=readdirSync(bin,{withFileTypes:true}).filter(e=>e.isFile()).map(e=>facts(join(bin,e.name))).sort((a,b)=>a.path.localeCompare(b.path,'en'));
  const capturedAt=new Date().toISOString();
  const documentation=['git.adoc','git-status.adoc','git-rev-parse.adoc'].map((source,i)=>{const raw=readFileSync(join(docsRoot,source),'utf8');const text=raw.slice(0,15000);return {section:['overview','status','root'][i],text,sha256:hash(text),sourceVersion:version,source,classification:'PRIVATE',capturedAt};});
  // Include version-associated documentation pins in the native closure as well.
  const reviewedPolicy={kind:'native-files-v1',files,projectFiles:[facts(join(root,'.git','config'))],absentProjectPaths:['.git/commondir','.git/config.worktree','.git/objects/info/alternates','.git/objects/info/http-alternates','.git/modules'],projectDirectories:['.git','.git/objects','.git/objects/info','.git/refs'],environment};
  return {schemaVersion:1,toolId:tool,projectId:project,ownerPrincipalId:local,installedVersion:version,manifestJson:JSON.stringify(manifest),manifestFingerprint:p.manifestFingerprint,executableSha256:p.executable.sha256,executableFileId:p.executable.fileId,executablePath:executable,codeInputsDigest:p.codeInputsSha256,codeInputPaths,packageRoot:bin,packageDigest:hash(JSON.stringify(reviewedPolicy)),reviewedPolicy,state:'REGISTERED',qualification:'NOT_VERIFIED',enabled:false,documentation,createdAt:capturedAt};
}
export function tree(root){const entries=[];function walk(dir){for(const e of readdirSync(dir,{withFileTypes:true})){const path=join(dir,e.name);if(e.isDirectory())walk(path);else entries.push([path.slice(root.length),hash(readFileSync(path))]);}}walk(root);return hash(JSON.stringify(entries));}
export const ROOT=resolve('.');
