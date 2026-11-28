import {createHash} from 'node:crypto';
import {lstatSync,readdirSync,readFileSync,realpathSync} from 'node:fs';
import {dirname,join,relative,resolve,sep} from 'node:path';
import {createRequire} from 'node:module';
import type {InstalledCliRegistration} from '@my-centcom/contracts';

/** Static attestation data only; this owner never imports or constructs an execution backend. */
export const INSTALLED_CLI_QUALIFICATION_PRODUCTION_FILES=['apps/daemon/src/plugins/registry/installedCliRegistration.ts','apps/daemon/src/plugins/drivers/genericFiniteCommandDriver.ts','apps/daemon/src/runs/remoteCliExecution.ts','apps/daemon/src/runtime/windows/supervisorMain.cs','apps/daemon/src/runtime/windows/windowsJobSupervisor.ts','apps/daemon/src/projects/installedCliAuthority.ts','apps/daemon/src/plugins/registry/installedCliQualification.ts','apps/daemon/src/runtime/boundedProcessHost.ts','apps/daemon/src/runtime/executionDiagnostics.ts','apps/daemon/src/runs/runExecutor.ts','apps/daemon/src/storage/sqliteLedger.ts','apps/daemon/src/context/projectViewService.ts','apps/daemon/src/artifacts/returnSnapshots.ts','apps/daemon/src/transports/mcp/gatewayServer.ts','apps/daemon/src/runtime/provisionedExecution.ts'] as const;

export type DependencyFile=NonNullable<InstalledCliRegistration['dependencyFiles']>[number];
const hash=(b:Buffer|string)=>createHash('sha256').update(b).digest('hex');
const refused=():never=>{throw new Error('CLI_DEPENDENCY_UNQUALIFIED');};
/** Revalidate the complete reviewed native file set; additions in code directories also refuse. */
export function inspectRegisteredDependencies(record:InstalledCliRegistration):{digest:string;files:DependencyFile[]} {
  if(!record.reviewedPolicy)return inspectInstalledDependencies(record.packageRoot);
  const files=record.reviewedPolicy.files;
  if(files.reduce((n,f)=>n+f.bytes,0)>256*1024*1024||files.some(f=>f.bytes>32*1024*1024))refused();
  for(const f of files){
    const st=lstatSync(f.path,{bigint:true});
    if(!st.isFile()||st.isSymbolicLink()||st.nlink!==BigInt(f.linkCount??1)||realpathSync.native(f.path).toLowerCase()!==resolve(f.path).toLowerCase()||`${st.dev}:${st.ino}`!==f.fileId||Number(st.size)!==f.bytes||hash(readFileSync(f.path))!==f.sha256)refused();
  }
  const expected=new Set(files.map(f=>resolve(f.path).toLowerCase()));
  for(const dir of new Set(files.map(f=>dirname(f.path))))for(const entry of readdirSync(dir,{withFileTypes:true})){
    if(entry.isSymbolicLink()||entry.isFile()&&!expected.has(join(dir,entry.name).toLowerCase()))refused();
  }
  return {files:files.map(({path,sha256,fileId,bytes})=>({path,sha256,fileId,bytes})),digest:hash(JSON.stringify(record.reviewedPolicy))};
}
/** Project configuration is code-bearing input. Pin it and refuse aliases before each native launch. */
export function verifyReviewedProject(record:InstalledCliRegistration,root:string):boolean {
  if(!record.reviewedPolicy)return true;
  try{
    for(const rel of [...record.reviewedPolicy.absentProjectPaths,...record.reviewedPolicy.projectDirectories])if(rel.split('/').some(p=>p==='.'||p==='..')||!resolve(root,rel).toLowerCase().startsWith((resolve(root)+sep).toLowerCase()))return false;
    for(const rel of record.reviewedPolicy.absentProjectPaths){try{lstatSync(join(root,rel));return false;}catch(e){if((e as NodeJS.ErrnoException).code!=='ENOENT')return false;}}
    for(const rel of record.reviewedPolicy.projectDirectories){const path=join(root,rel);if(!lstatSync(path).isDirectory()||lstatSync(path).isSymbolicLink()||realpathSync.native(path).toLowerCase()!==resolve(path).toLowerCase())return false;}
    for(const f of record.reviewedPolicy.projectFiles){
    const rel=relative(root,f.path);if(!rel||rel.startsWith('..')||resolve(root,rel)!==resolve(f.path))return false;
    let parent=dirname(f.path);while(parent.toLowerCase()!==root.toLowerCase()){
      if(lstatSync(parent).isSymbolicLink()||realpathSync.native(parent).toLowerCase()!==resolve(parent).toLowerCase())return false;
      const next=dirname(parent);if(next===parent)return false;parent=next;
    }
    const st=lstatSync(f.path,{bigint:true});if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1n||`${st.dev}:${st.ino}`!==f.fileId||Number(st.size)!==f.bytes||hash(readFileSync(f.path))!==f.sha256)return false;
  }return true;}catch{return false;}
}
/** Static package resolution only. This never imports target code or starts a child. */
export function inspectInstalledDependencies(packageRoot:string):{digest:string;files:DependencyFile[]} {
  const boundary=realpathSync.native(dirname(dirname(packageRoot))),packages=new Set<string>(),files:DependencyFile[]=[];let total=0;
  const inside=(p:string)=>p.toLowerCase().startsWith((boundary+sep).toLowerCase());
  function walk(dir:string,depth:number){
    if(depth>20)refused();
    for(const name of readdirSync(dir).sort()){
      const path=join(dir,name),before=lstatSync(path,{bigint:true});
      if(before.isSymbolicLink()||!inside(path)||realpathSync.native(path).toLowerCase()!==resolve(path).toLowerCase())refused();
      if(before.isDirectory()){if(name!=='node_modules')walk(path,depth+1);continue;}
      if(!before.isFile()||before.nlink!==1n||before.size>32n*1024n*1024n||files.length>=4000)refused();
      total+=Number(before.size);if(total>256*1024*1024)refused();
      const bytes=readFileSync(path),after=lstatSync(path,{bigint:true});
      if(before.ino!==after.ino||before.dev!==after.dev||before.size!==after.size||before.mtimeNs!==after.mtimeNs)refused();
      files.push({path,sha256:hash(bytes),fileId:`${before.dev}:${before.ino}`,bytes:bytes.length});
    }
  }
  function visit(root:string){
    if(packages.has(root.toLowerCase()))return;
    if(packages.size>=64||!inside(root))refused();packages.add(root.toLowerCase());
    const pkg=JSON.parse(readFileSync(join(root,'package.json'),'utf8'));walk(root,0);
    const req=createRequire(join(root,'package.json'));
    for(const name of Object.keys(pkg.dependencies??{}).sort()){
      if(!/^(@[a-z0-9._-]+\/)?[a-z0-9._-]+$/i.test(name))refused();
      let entry:string;try{entry=req.resolve(name+'/package.json');}catch{entry=req.resolve(name);}
      let dir=dirname(entry),found=false;
      for(let n=0;n<12&&inside(dir);n++,dir=dirname(dir)){
        try{const meta=JSON.parse(readFileSync(join(dir,'package.json'),'utf8'));if(meta.name===name){visit(realpathSync.native(dir));found=true;break;}}catch(e){if(e instanceof Error&&e.message==='CLI_DEPENDENCY_UNQUALIFIED')throw e;}
      }
      if(!found)refused();
    }
  }
  visit(realpathSync.native(packageRoot));files.sort((a,b)=>a.path.toLowerCase().localeCompare(b.path.toLowerCase(),'en'));
  const digest=hash(files.map(f=>relative(boundary,f.path).replaceAll('\\','/').toLowerCase()+'\t'+f.sha256+'\t'+f.fileId+'\t'+f.bytes).join('\n'));
  return {digest,files};
}

/** Validate the deliberately finite scalar schema; no evaluation or unknown JSON-schema dialect. */
export function validateFiniteArguments(schema:Record<string,unknown>,value:unknown):Record<string,string|number|boolean|null> {
  if(!value||typeof value!=='object'||Array.isArray(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))throw new Error('CLI_ARGUMENTS_INVALID');
  const props=schema.properties as Record<string,Record<string,unknown>>|undefined,required=schema.required as string[]|undefined;
  if(schema.type!=='object'||schema.additionalProperties!==false||!props||!Array.isArray(required))throw new Error('CLI_ARGUMENT_SCHEMA_INVALID');
  if(Object.keys(schema).some(k=>!['type','additionalProperties','properties','required','description','title'].includes(k))||required.some(k=>typeof k!=='string'||!Object.hasOwn(props,k))||new Set(required).size!==required.length)throw new Error('CLI_ARGUMENT_SCHEMA_INVALID');
  const input=value as Record<string,unknown>;if(Object.keys(input).length>32||required.some(k=>!Object.hasOwn(input,k)))throw new Error('CLI_ARGUMENTS_INVALID');
  const result:Record<string,string|number|boolean|null>={};
  for(const key of Object.keys(input).sort()){
    const spec=props[key],v=input[key];if(!spec||['__proto__','prototype','constructor'].includes(key)||v===undefined)throw new Error('CLI_ARGUMENTS_INVALID');
    if(Object.keys(spec).some(k=>!['type','const','enum','minLength','maxLength','pattern','minimum','maximum','description','title'].includes(k)))throw new Error('CLI_ARGUMENT_SCHEMA_INVALID');
    if(Object.hasOwn(spec,'const')&&v!==spec.const)throw new Error('CLI_ARGUMENTS_INVALID');
    if(Object.hasOwn(spec,'enum')&&(!Array.isArray(spec.enum)||!spec.enum.includes(v)))throw new Error('CLI_ARGUMENTS_INVALID');
    if(spec.type==='string'){
      if(typeof v!=='string'||v.startsWith('-')||/[;&|`$<>\u0000-\u001f\u007f-\u009f]/.test(v)||v.length<Number(spec.minLength??0)||v.length>Number(spec.maxLength??4096)||(spec.pattern&&!new RegExp(String(spec.pattern)).test(v)))throw new Error('CLI_ARGUMENTS_INVALID');
    }else if(spec.type==='number'||spec.type==='integer'){
      if(typeof v!=='number'||!Number.isFinite(v)||(spec.type==='integer'&&!Number.isInteger(v))||v<Number(spec.minimum??-Infinity)||v>Number(spec.maximum??Infinity))throw new Error('CLI_ARGUMENTS_INVALID');
    }else if(spec.type==='boolean'){if(typeof v!=='boolean')throw new Error('CLI_ARGUMENTS_INVALID');}
    else throw new Error('CLI_ARGUMENT_SCHEMA_INVALID');
    result[key]=v as string|number|boolean|null;
  }
  return result;
}
