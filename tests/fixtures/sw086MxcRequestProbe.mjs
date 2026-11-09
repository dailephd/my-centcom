// Discovery only. Never installs a package, prepares the host or creates an environment.
import fs from 'node:fs';import path from 'node:path';import {createRequire} from 'node:module';
const root=path.resolve(import.meta.dirname,'../..'),base=path.join(root,'.switchyard-dev/cache/sw086'),require=createRequire(import.meta.url);
let sdk;try{sdk=require.resolve('@microsoft/mxc-sdk/v1');}catch{}
const receipt={capturedAt:new Date().toISOString(),node:process.versions.node,sdkInstalled:!!sdk,requestProbe:'NOT_RUN',reason:sdk?'SDK_PRESENT_REQUIRES_REVIEWED_REQUEST_CONTRACT':'SDK_MISSING',installationPerformed:false,environmentCreated:false,hostPreparationPerformed:false};
fs.writeFileSync(path.join(base,'mxc-request-probe.json'),JSON.stringify(receipt,null,2));console.log(JSON.stringify(receipt));
