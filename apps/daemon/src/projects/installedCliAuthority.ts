import {createHash,randomBytes,timingSafeEqual} from 'node:crypto';
import {lstatSync,realpathSync} from 'node:fs';
import {join} from 'node:path';
import {TrustedInstalledCliScopeSchema,type TrustedInstalledCliScope} from '@my-centcom/contracts';
import type {SqliteLedger,RunDetail,ApprovalRow} from '../storage/sqliteLedger.js';
import type {RemotePrincipalContext} from './remoteTokenVerifier.js';
import type {InstalledCliRegistrations} from '../plugins/registry/installedCliRegistration.js';

export const INSTALLED_CLI_WARNING_VERSION='trusted-installed-cli-caller-v1' as const;
export const INSTALLED_CLI_WARNING='NOT_ISOLATED: This reviewed CLI runs as your Windows user and inherits your ordinary filesystem and network privileges. Fixed commands and observed file hashes are not an OS filesystem sandbox. READ consent does not permit index writes; ACTION requires separate consent and one-time local approval.';
const hash=(s:string)=>createHash('sha256').update(s).digest('hex');
const key=(p:string,j:string,t:string,o:string)=>JSON.stringify([p,j,t,o]);
type TrustedGrantInput={principalId:string;projectId:string;pluginId:string;operationId:string;effectClass:'read'|'write_project';expiresAt:string;warningVersion:string;outputDirectory:string};
const denied=():never=>{throw new Error('TRUSTED_INSTALLED_CLI_DENIED');};

/** C03 policy over existing exact grants, approval challenges and immutable audit chain. Chrome policy is unchanged. */
export class InstalledCliAuthority {
  private leases=new Map<string,RemotePrincipalContext>();
  constructor(private ledger:SqliteLedger,private installed:InstalledCliRegistrations,private now:()=>number=Date.now){}
  private principal(principalId:string){return this.ledger.getRemotePrincipal(principalId)??(this.ledger.principalIsEnabled(principalId)?{principalId,enabled:true,epoch:0}:undefined);}
  private definition(projectId:string,pluginId:string,operationId:string){
    const record=this.ledger.installedCliRegistrations().find(r=>r.toolId===pluginId),pinned=this.installed.registry.get(pluginId),operation=pinned?.operations.find(o=>o.operationId===operationId),root=this.ledger.getProjectRoot(projectId);
    if(!record||!pinned||!operation||!root||record.projectId!==projectId||record.state!=='REVIEWED'||!record.enabled||record.qualification!=='QUALIFIED'||record.executionProfile!=='TRUSTED_INSTALLED_CLI_CALLER'||!record.qualifiedOperations?.includes(operationId as never)||pinned.manifestFingerprint!==record.manifestFingerprint||!['read','write_project'].includes(operation.effectClass))return denied();
    if(lstatSync(root).isSymbolicLink()||realpathSync.native(root).toLowerCase()!==root.toLowerCase())return denied();
    return {record,pinned,operation,root};
  }
  private expected(principalId:string,projectId:string,pluginId:string,operationId:string,epoch:number,expiresAt:string):TrustedInstalledCliScope {
    const d=this.definition(projectId,pluginId,operationId);
    return TrustedInstalledCliScopeSchema.parse({schemaVersion:1,profile:'TRUSTED_INSTALLED_CLI_CALLER',executionIdentity:'CALLER_TOKEN',principalId,projectId,pluginId,operationId,effectClass:d.operation.effectClass,epoch,expiresAt,projectRootSha256:hash(d.root.toLowerCase()),outputRootSha256:hash(join(d.root,'.my-dev-kit').toLowerCase()),executableSha256:d.pinned.executable.sha256,codeInputsDigest:d.record.codeInputsDigest,dependencyDigest:d.record.dependencyDigest,manifestFingerprint:d.record.manifestFingerprint,qualificationEvidence:d.record.qualificationEvidence,warningVersion:INSTALLED_CLI_WARNING_VERSION});
  }
  async grantTrusted(localPrincipalId:string,input:TrustedGrantInput){
    if(!this.ledger.getRemotePrincipal(input.principalId))return denied();
    return this.issueTrusted(localPrincipalId,input);
  }
  async grantLocalTrusted(localPrincipalId:string,input:TrustedGrantInput){
    if(input.principalId!==localPrincipalId||this.ledger.getRemotePrincipal(localPrincipalId))return denied();
    return this.issueTrusted(localPrincipalId,input);
  }
  private async issueTrusted(localPrincipalId:string,input:TrustedGrantInput){
    const d=this.definition(input.projectId,input.pluginId,input.operationId),remote=this.principal(input.principalId),checked=await this.installed.inspect(input.pluginId);
    if(!this.ledger.principalIsEnabled(localPrincipalId)||d.record.ownerPrincipalId!==localPrincipalId||!remote?.enabled||(!this.ledger.getRemotePrincipal(input.principalId)&&input.principalId!==localPrincipalId)||checked?.identity!=='VERIFIED'||input.warningVersion!==INSTALLED_CLI_WARNING_VERSION||input.effectClass!==d.operation.effectClass||input.outputDirectory!==join(d.root,'.my-dev-kit')||Date.parse(input.expiresAt)<=this.now()||Date.parse(input.expiresAt)>this.now()+600000)return denied();
    const scope=this.expected(input.principalId,input.projectId,input.pluginId,input.operationId,remote.epoch,input.expiresAt),scopeJson=JSON.stringify(scope),grantId='grant.'+randomBytes(18).toString('base64url');
    if(!this.ledger.verifyCodingChain().ok)return denied();
    // Audit first. A later INSERT failure leaves an unused review event, never an unaudited grant.
    this.ledger.appendCodingEvent({at:new Date(this.now()).toISOString(),runId:'consent.'+hash(scopeJson),subjectKind:'GRANT',subjectId:grantId,event:'TRUSTED_INSTALLED_CLI_CONSENT',decision:'ALLOWED',detail:{scopeSha256:hash(scopeJson),profile:scope.profile,warningVersion:scope.warningVersion,epoch:scope.epoch,expiresAt:scope.expiresAt}});
    this.ledger.insertGrant({grantId,principalId:input.principalId,projectId:input.projectId,pluginId:input.pluginId,operationId:input.operationId,maxEffectClass:scope.effectClass,expiresAtIso:scope.expiresAt,requiresConfirmation:true,consentMode:'LOCAL_CONFIRM',trustedScopeJson:scopeJson,remoteEpoch:remote.epoch});return grantId;
  }
  private stored(principalId:string,projectId:string,pluginId:string,operationId:string){
    try{
      const p=this.principal(principalId);if(!p?.enabled||!this.ledger.verifyCodingChain().ok)return undefined;
      for(const g of this.ledger.findGrants(principalId,projectId,pluginId,operationId)){
        if(Date.parse(g.expiresAt)<=this.now()||!g.requiresConfirmation)continue;
        const raw=this.ledger.getTrustedGrantScope(g.grantId);if(!raw||raw.epoch!==p.epoch)continue;
        const scope=TrustedInstalledCliScopeSchema.parse(JSON.parse(raw.scopeJson)),expected=this.expected(principalId,projectId,pluginId,operationId,p.epoch,g.expiresAt);
        if(JSON.stringify(scope)!==JSON.stringify(expected)||g.maxEffectClass!==scope.effectClass)continue;
        const audit=this.ledger.readCodingEvents({subjectId:g.grantId}).find(e=>e.event==='TRUSTED_INSTALLED_CLI_CONSENT'&&e.decision==='ALLOWED'&&JSON.parse(e.detailJson).scopeSha256===hash(raw.scopeJson));
        if(audit)return {grantId:g.grantId,consentBindingJson:raw.scopeJson,scope};
      }
    }catch{/* deny */}return undefined;
  }
  /** Verification context is ephemeral and short-lived; no bearer or refresh credential is persisted. */
  admit(p:RemotePrincipalContext,projectId:string,pluginId:string,operationId:string,kind:'read'|'action'){
    const g=this.stored(p.principalId,projectId,pluginId,operationId),required=kind==='read'?'centcom:run_read':'centcom:run_action';
    if(!g||g.scope.epoch!==p.epoch||p.expiresAt<=this.now()||!p.scopes.includes(required)||(kind==='read')!==(g.scope.effectClass==='read'))return denied();
    this.leases.set(key(p.principalId,projectId,pluginId,operationId),{...p,expiresAt:Math.min(p.expiresAt,this.now()+10000)});return g;
  }
  authorize(principalId:string,projectId:string,pluginId:string,operationId:string){return !!this.stored(principalId,projectId,pluginId,operationId);}
  /** Trusted run owner uses the canonical scope; no credential or model-supplied proof is returned. */
  currentConsent(principalId:string,projectId:string,pluginId:string,operationId:string){return this.stored(principalId,projectId,pluginId,operationId);}
  authorizeLaunch(principalId:string,projectId:string,pluginId:string,operationId:string){
    const g=this.stored(principalId,projectId,pluginId,operationId),p=this.leases.get(key(principalId,projectId,pluginId,operationId));
    return g&&p&&p.expiresAt>this.now()&&p.epoch===g.scope.epoch&&p.scopes.includes(g.scope.effectClass==='read'?'centcom:run_read':'centcom:run_action')?g:undefined;
  }
  issueApproval(principalId:string,runId:string,kind:'read'|'action'){
    const run=this.ledger.getRunDetailForPrincipal(principalId,runId);if(!run||run.lifecycleState!=='AWAITING_USER_APPROVAL')return denied();
    const grant=this.stored(principalId,run.projectId,run.pluginId,run.operationId);if(!grant||(kind==='read')!==(grant.scope.effectClass==='read'))return denied();
    const approvalId='appr.'+randomBytes(24).toString('base64url'),approvalCode=randomBytes(32).toString('base64url'),expiresAt=new Date(Math.min(Date.parse(grant.scope.expiresAt),this.now()+120000)).toISOString();
    this.ledger.insertApprovalChallenge({approvalId,runId,principalId,codeSha256:hash(approvalCode),fingerprint:run.fingerprint,expiresAtIso:expiresAt,createdAtIso:new Date(this.now()).toISOString()});return {approvalId,approvalCode,expiresAt};
  }
  verifyApprovalProof(run:RunDetail,approval:ApprovalRow,code:string,requireUnconsumed:boolean){
    if(approval.principalId!==run.principalId||approval.runId!==run.runId||approval.fingerprint!==run.fingerprint||(requireUnconsumed&&(approval.consumedAt!==null||Date.parse(approval.expiresAt)<=this.now())))return false;
    const actual=Buffer.from(hash(code),'hex'),expected=Buffer.from(approval.codeSha256,'hex');return expected.length===actual.length&&timingSafeEqual(actual,expected);
  }
}
