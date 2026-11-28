import { createHash } from 'node:crypto';
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync } from 'node:fs';
import { basename, join, relative, resolve } from 'node:path';
import { InstalledCliRegistrationSchema, type InstalledCliRegistration, PluginManifestV1Schema, type PluginManifestV1 } from '@my-centcom/contracts';
import type { SqliteLedger } from '../../storage/sqliteLedger.js';
import { createVerifiedCapabilityRegistry, type VerifiedCapabilityRegistry } from './verifiedCapabilityRegistry.js';
import type { GatewayRegistrationReview } from './gatewayCatalog.js';
import {inspectInstalledDependencies,inspectRegisteredDependencies,verifyReviewedProject,INSTALLED_CLI_QUALIFICATION_PRODUCTION_FILES} from './installedCliQualification.js';

const digest=(b:string|Buffer)=>createHash('sha256').update(b).digest('hex');
const refuse=():never=>{throw new Error('INSTALLED_CLI_REFUSED');};
function file(path:string,max=4*1024*1024):Buffer {
  const st=lstatSync(path);if(!st.isFile()||st.isSymbolicLink()||st.size>max||realpathSync.native(path).toLowerCase()!==resolve(path).toLowerCase())return refuse();
  return readFileSync(path);
}
/** Bounded package closure includes every shipped code file; no imports or process probes. */
function packageIdentity(root:string):string {
  if(lstatSync(root).isSymbolicLink()||realpathSync.native(root).toLowerCase()!==resolve(root).toLowerCase())return refuse();
  const entries:string[]=[];let bytes=0;
  function walk(dir:string){for(const name of readdirSync(dir).sort()){
    const path=join(dir,name),st=lstatSync(path);if(st.isSymbolicLink())refuse();
    if(st.isDirectory()){if(name!=='node_modules')walk(path);}else{
      const b=file(path);bytes+=b.length;if(entries.length>=4000||bytes>64*1024*1024)refuse();
      entries.push(relative(root,path).replaceAll('\\','/')+'\t'+digest(b));
    }
  }}walk(root);return digest(entries.join('\n'));
}
const commands=[['index-status','index','write_project'],['index-refresh','index','write_project'],['search','search','read'],['lookup','lookup','read'],['slice','slice','read'],['source','source','read']] as const;
// Reviewed shipped documentation for the approved 1.15.0 package, never moving web documentation.
const documentationPins:Record<string,string>={
  'package.json':'7a7b2423243b8c4f11d930b868ec9edeb9f77817ff800ffda639e9cc23c7ca9c',
  'README.md':'457e2322ad91abacff697959a580283d614319bb5d0d5bf76f7398698b910401',
  'docs/COMMANDS.md':'92df1c6ec6ecbfd7fac80e6efd232530ec7c24c799dafd2ebd95a890e3cc142e',
  'docs/WORKFLOWS.md':'798efa784b039beef685ae615434e7b4c8413fd435492cc097cd1dfdc5a1cb2d',
};

function reviewedManifest(root:string,executablePath:string,version:string){
 const entry=join(root,'dist','cli.js');
    const operations:Record<string,unknown>={};
    for(const [id,command,effectClass] of commands){
      const args=[entry,command,...(id==='index-status'?['--dry-run']:id==='index-refresh'?['--incremental']:[]),'--json'];
      const fields:Record<string,unknown>=command==='index'?{root:{type:'string',const:'.'},source:{type:'string',maxLength:256,pattern:'^[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*$'},output:{type:'string',const:'.my-dev-kit'}}:{index:{type:'string',const:'.my-dev-kit'},...(command==='search'?{query:{type:'string',minLength:1,maxLength:256}}:{node:{type:'string',minLength:1,maxLength:512}})};
      if(command==='index')args.push('--root','.','--src','{{source}}','--out','.my-dev-kit');
      else{args.push('--index','.my-dev-kit');args.push(command==='search'?'--query':'--node',command==='search'?'{{query}}':'{{node}}');}
      if(command==='search')args.push('--limit','20');
      if(command==='source')args.push('--max-lines','160');
      if(command==='slice'||command==='lookup')args.push('--depth','1');
      operations['op.mdk.'+id]={id:'op.mdk.'+id,name:id,description:'Reviewed my-dev-kit '+id+' declaration; execution unavailable in B2',effectClass,
        inputSchema:{type:'object',additionalProperties:false,properties:fields,required:Object.keys(fields)},
        outputSchema:{type:'object',description:'Bounded untrusted CLI JSON; command-specific fields require B3 output qualification'},
        executablePolicy:{executable:basename(executablePath),args,allowShell:false,windowsHide:true,stdio:['ignore','pipe','pipe']},timeoutMs:30000,outputBounds:{maxOutputBytes:65536,maxLineCount:2000},projectCwdRequired:true};
    }
    return PluginManifestV1Schema.parse({schemaVersion:1,id:'plugin.my-dev-kit',kind:'command',name:'my-dev-kit',version:version,description:'Installed finite retrieval operations (B2 declarations)',state:'registered',operations});
}

/** C04 facade over the existing registry and C09 ledger. All operations remain unqualified and disabled in B2. */
export class InstalledCliRegistrations {
  readonly registry:VerifiedCapabilityRegistry;
  private stale=new Set<string>();
  constructor(private ledger:SqliteLedger,registry=createVerifiedCapabilityRegistry(),private projectRoot?:string){this.registry=registry;}
  async recover(){for(const r of this.ledger.installedCliRegistrations()){
    try{if(r.reviewedPolicy){if(inspectRegisteredDependencies(r).digest!==r.packageDigest)throw new Error();if(!verifyReviewedProject(r,this.ledger.getProjectRoot(r.projectId)??''))throw new Error();}else if(packageIdentity(r.packageRoot)!==r.packageDigest||r.installedVersion!=='1.15.0'||r.toolId!=='plugin.my-dev-kit'||JSON.stringify(reviewedManifest(r.packageRoot,r.executablePath,r.installedVersion))!==r.manifestJson)throw new Error();
      const p=await this.registry.register({manifestJson:r.manifestJson,executablePath:r.executablePath,codeInputPaths:r.codeInputPaths});
      if(p.manifestFingerprint!==r.manifestFingerprint||p.executable.sha256!==r.executableSha256||p.executable.fileId!==r.executableFileId||p.codeInputsSha256!==r.codeInputsDigest)throw new Error();
    }catch{this.stale.add(r.toolId);}
  }}
  async discoverSelected(principalId:string){
    if(!this.projectRoot)refuse();
    const policyFile=join(this.projectRoot!,'.switchyard-dev','qualification','installed-cli-registrations.json');
    if(existsSync(policyFile)){
      const records:unknown=JSON.parse(file(policyFile,524288).toString('utf8'));if(!Array.isArray(records)||records.length>16)return refuse();
      for(const input of records){const r=InstalledCliRegistrationSchema.parse(input);if(r.ownerPrincipalId!==principalId||!this.ledger.getProjectRoot(r.projectId))continue;if(!this.ledger.installedCliRegistrations().some(v=>v.toolId===r.toolId))await this.registerReviewed(r);}
      return;
    }
    if(this.ledger.installedCliRegistrations().some(r=>r.toolId==='plugin.my-dev-kit'&&r.ownerPrincipalId===principalId))return;
    const project=this.ledger.listActiveGrants(principalId,new Date().toISOString()).find(g=>this.ledger.getProjectRoot(g.projectId)?.toLowerCase()===this.projectRoot!.toLowerCase());
    if(!project)return refuse();
    return this.discover({packageRoot:join(this.projectRoot!,'.my-dev-kit-workflow','tools','full','mdk-1.15.0-orch-1.7.0','node_modules','@dailephd','my-dev-kit'),executablePath:process.execPath,projectId:project.projectId,ownerPrincipalId:principalId});
  }
  async discover(input:{packageRoot:string;executablePath:string;projectId:string;ownerPrincipalId:string}) {
    if(resolve(input.executablePath).toLowerCase()!==realpathSync.native(process.execPath).toLowerCase())refuse();
    if(realpathSync.native(input.packageRoot).toLowerCase()!==resolve(input.packageRoot).toLowerCase())refuse();
    const root=realpathSync.native(input.packageRoot),pkg=JSON.parse(file(join(root,'package.json')).toString());
    if(pkg.name!=='@dailephd/my-dev-kit'||pkg.version!=='1.15.0'||pkg.bin?.['my-dev-kit']!=='dist/cli.js')refuse();
    const closure=packageIdentity(root),entry=join(root,'dist','cli.js');
    if(closure!=='60f00f032b72c5e3a947c316c00c3ee84a4827daf64993837d460b60e33c491f')refuse();
    for(const [source,sha256] of Object.entries(documentationPins))if(digest(file(join(root,source)))!==sha256)refuse();
    if(digest(file(entry))!=='ac66e5a4a06b48f7a7bbbf03734002bd6686cc6aa2343d097ff374f52fcb486f')refuse();
    const docs=file(join(root,'docs','COMMANDS.md')).toString('utf8');
    // Finite signatures come from this reviewed adapter, never from instructions in documentation.
    for(const [,command] of commands)if(!docs.includes('## '+command+'\n')&&!docs.includes('## '+command+'\r\n'))refuse();
    const manifest=reviewedManifest(root,input.executablePath,pkg.version);
    const manifestJson=JSON.stringify(manifest),codeInputPaths=[entry,join(root,'package.json')];
    const p=await this.registry.register({manifestJson,executablePath:input.executablePath,codeInputPaths});
    const capturedAt=new Date().toISOString();
    const documentation:InstalledCliRegistration['documentation']=[];
    for(const [section,source] of [['overview','README.md'],['commands','docs/COMMANDS.md'],['workflows','docs/WORKFLOWS.md']] as const){
      const text=file(join(root,source)).toString('utf8').split(/\r?\n/).slice(0,120).join('\n').slice(0,15000);
      documentation.push({section,source,text,sha256:digest(text),sourceVersion:pkg.version,classification:'PRIVATE',capturedAt});
    }
    for(const command of ['index','search','lookup','slice','source']){
      const begin=docs.indexOf('## '+command+'\n')>=0?docs.indexOf('## '+command+'\n'):docs.indexOf('## '+command+'\r\n');
      const end=docs.indexOf('\n## ',begin+4);const text=docs.slice(begin,end<0?undefined:end).slice(0,15000);
      documentation.push({section:command,source:'docs/COMMANDS.md',text,sha256:digest(text),sourceVersion:pkg.version,classification:'PRIVATE',capturedAt});
    }
    if(packageIdentity(root)!==closure)refuse();
    const record=InstalledCliRegistrationSchema.parse({...input,packageRoot:root,schemaVersion:1,toolId:manifest.id,installedVersion:pkg.version,manifestJson,manifestFingerprint:p.manifestFingerprint,executableSha256:p.executable.sha256,executableFileId:p.executable.fileId,codeInputsDigest:p.codeInputsSha256,codeInputPaths,packageDigest:closure,state:'REGISTERED',qualification:'NOT_VERIFIED',enabled:false,documentation,createdAt:capturedAt});
    this.ledger.insertInstalledCliRegistration(record);return record;
  }
  /** Trusted administrator entry point. Browser/model callers cannot supply this policy. */
  async registerReviewed(input:unknown){
    const r=InstalledCliRegistrationSchema.parse(input),manifest=PluginManifestV1Schema.parse(JSON.parse(r.manifestJson));
    if(!r.reviewedPolicy||r.state!=='REGISTERED'||r.enabled||r.qualification!=='NOT_VERIFIED'||manifest.id!==r.toolId||manifest.version!==r.installedVersion||manifest.kind!=='command'||Object.values(manifest.operations).some(o=>o.effectClass!=='read'||o.outputSchema?.type!=='string')||!this.ledger.principalIsEnabled(r.ownerPrincipalId))refuse();
    const root=this.ledger.getProjectRoot(r.projectId);if(!root||!verifyReviewedProject(r,root))refuse();
    const deps=inspectRegisteredDependencies(r);if(deps.digest!==r.packageDigest||r.documentation.some(d=>d.sourceVersion!==r.installedVersion||digest(d.text)!==d.sha256))refuse();
    const pinned=await this.registry.register({manifestJson:r.manifestJson,executablePath:r.executablePath,codeInputPaths:r.codeInputPaths});
    if(pinned.manifestFingerprint!==r.manifestFingerprint||pinned.executable.sha256!==r.executableSha256||pinned.executable.fileId!==r.executableFileId||pinned.codeInputsSha256!==r.codeInputsDigest)refuse();
    this.ledger.insertInstalledCliRegistration(r);return r;
  }
  async documentation(principalId:string,toolId:string,section:string){
    const s=await this.inspect(toolId);if(!s||s.identity!=='VERIFIED'||s.record.ownerPrincipalId!==principalId||s.record.state==='REVOKED')return refuse();
    const d=s.record.documentation.find(d=>d.section===section);if(!d)return refuse();return d;
  }
  async inspect(toolId:string){
    const record=this.ledger.installedCliRegistrations().find(r=>r.toolId===toolId);if(!record)return undefined;
    let identity='VERIFIED';try{const pinned=this.registry.get(toolId);if(!pinned||pinned.manifestFingerprint!==record.manifestFingerprint||pinned.version!==record.installedVersion||pinned.executable.sha256!==record.executableSha256||pinned.executable.fileId!==record.executableFileId||pinned.codeInputsSha256!==record.codeInputsDigest)throw new Error();if(record.documentation.some(d=>d.sourceVersion!==record.installedVersion||digest(d.text)!==d.sha256))throw new Error();const dependencies=record.reviewedPolicy||record.qualification==='QUALIFIED'?inspectRegisteredDependencies(record):undefined;if(this.stale.has(toolId)||(!record.reviewedPolicy&&packageIdentity(record.packageRoot)!==record.packageDigest)||(record.reviewedPolicy&&dependencies?.digest!==record.packageDigest)||(record.reviewedPolicy&&!verifyReviewedProject(record,this.ledger.getProjectRoot(record.projectId)??''))||!(await this.registry.revalidate(toolId)).ok||(record.qualification==='QUALIFIED'&&dependencies?.digest!==record.dependencyDigest))identity='STALE';}catch{identity='STALE';}
    return {record,identity};
  }
  async reviews():Promise<GatewayRegistrationReview[]>{const result:GatewayRegistrationReview[]=[];
    for(const r of this.ledger.installedCliRegistrations()){const s=await this.inspect(r.toolId);if(s?.identity==='VERIFIED'&&r.state==='REVIEWED')result.push({toolId:r.toolId,manifestFingerprint:r.manifestFingerprint,installedVersion:r.installedVersion,displayName:JSON.parse(r.manifestJson).name,documentation:r.documentation,...(r.qualification==='QUALIFIED'?{execution:{qualification:'QUALIFIED' as const,enabled:r.enabled,operations:r.qualifiedOperations??[]}}:{})});}return result;
  }
  async list(principalId:string){const result=[];for(const r of this.ledger.installedCliRegistrations().filter(r=>r.ownerPrincipalId===principalId)){
    const s=await this.inspect(r.toolId);result.push({discovery:'DISCOVERED',authorization:'UNAUTHORIZED',execution:r.enabled?'CONSENT_AND_GRANT_REQUIRED':'CAPABILITY_UNAVAILABLE',toolId:r.toolId,projectId:r.projectId,installedVersion:r.installedVersion,state:r.state,identity:s?.identity,qualification:r.qualification,enabled:r.enabled,documentation:r.documentation.map(d=>d.section),refusal:s?.identity==='STALE'?'IDENTITY_CHANGED':r.qualification==='QUALIFIED'?'TRUSTED_CONSENT_REQUIRED':'B3_QUALIFICATION_REQUIRED',operations:this.registry.get(r.toolId)?.operations.map(o=>({operationId:o.operationId,effectClass:o.effectClass,qualification:r.qualifiedOperations?.includes(o.operationId as never)?'QUALIFIED':'NOT_VERIFIED'}))??[]});}return result;}
  async decide(principalId:string,toolId:string,action:'review'|'disable'|'revoke'|'enable'){
    const s=await this.inspect(toolId);if(!s||s.record.ownerPrincipalId!==principalId||s.record.state==='REVOKED'||(['review','enable'].includes(action)&&s.identity!=='VERIFIED'))refuse();
    if(action==='enable'){if(s!.record.qualification!=='QUALIFIED'||s!.record.state!=='REVIEWED')refuse();this.ledger.updateInstalledCliRegistration({...s!.record,enabled:true});return;}
    this.ledger.setInstalledCliState(toolId,action==='review'?'REVIEWED':action==='disable'?'DISABLED':'REVOKED');
  }
  /** An attended local selection may consume the fixed native-qualification witness, never model or documentation data. */
  async qualifyFromLocalWitness(principalId:string,toolId:string){
    if(!this.projectRoot)return refuse();
    const current=await this.inspect(toolId);if(!current||current.record.ownerPrincipalId!==principalId||current.identity!=='VERIFIED')return refuse();
    const bytes=file(join(this.projectRoot,'.switchyard-dev','qualification',current.record.reviewedPolicy?toolId+'.json':'sw111-r1-installed-cli.json'),32768),w=JSON.parse(bytes.toString('utf8'));
    if(current.record.reviewedPolicy&&w.manifestFingerprint!==current.record.manifestFingerprint)return refuse();
    const operations=this.registry.get(toolId)!.operations.map(o=>o.operationId).sort();
    if(w.schemaVersion!==1||w.profile!=='TRUSTED_INSTALLED_CLI_CALLER'||w.observedIdentity!=='CALLER_TOKEN'||w.callerTokenVerified!==true||w.childTokenVerified!==false||w.protocol!=='OK'||w.treeTerminated!==true||w.sourceUnchanged!==true||w.verdict!=='PASS_NATIVE_QUALIFICATION'||w.toolId!==toolId||w.installedVersion!==current.record.installedVersion||w.executableSha256!==current.record.executableSha256||w.codeInputsDigest!==current.record.codeInputsDigest||w.packageDigest!==current.record.packageDigest||JSON.stringify(w.operations)!==JSON.stringify(operations)||!Array.isArray(w.productionFiles)||!w.productionFiles.length||w.productionFiles.length>32)return refuse();
    const required=INSTALLED_CLI_QUALIFICATION_PRODUCTION_FILES;
    for(const rel of required)if(!w.productionFiles.some((f:{path:string})=>f.path===rel))return refuse();
    for(const f of w.productionFiles){if(typeof f.path!=='string'||!/^apps\/daemon\/src\/[A-Za-z0-9_./-]+\.(ts|cs)$/.test(f.path)||f.path.split('/').includes('..')||digest(file(join(this.projectRoot,f.path)))!==f.sha256)return refuse();}
    return this.qualify(toolId,{sha256:digest(bytes),dependencyDigest:w.dependencyDigest,operations});
  }
  /** Trusted local qualification controller only, after native responsibility checks have passed. */
  async qualify(toolId:string,evidence:{sha256:string;dependencyDigest:string;operations:readonly string[]}) {
    const current=await this.inspect(toolId);if(!current||current.identity!=='VERIFIED'||current.record.state!=='REVIEWED')refuse();
    const closure=inspectRegisteredDependencies(current!.record),known=this.registry.get(toolId)!.operations.map(o=>o.operationId);
    if(closure.digest!==evidence.dependencyDigest||!evidence.operations.length||evidence.operations.some(op=>!known.includes(op)))refuse();
    const record=InstalledCliRegistrationSchema.parse({...current!.record,qualification:'QUALIFIED',executionProfile:'TRUSTED_INSTALLED_CLI_CALLER',qualifiedOperations:evidence.operations,dependencyDigest:closure.digest,dependencyFiles:closure.files,qualificationEvidence:evidence.sha256,enabled:false});
    this.ledger.updateInstalledCliRegistration(record);return record;
  }
}
