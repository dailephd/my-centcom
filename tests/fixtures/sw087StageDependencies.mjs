// SW-087: download-only, exact versions; no package scripts or native code executed.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
const root = path.resolve(import.meta.dirname, '../..');
const base = path.join(root, '.switchyard-dev/cache/sw087');
const stage = path.join(root, '.switchyard-dev/tools/sw087/sdk/package/node_modules');
fs.mkdirSync(stage, {recursive:true});
const keys = JSON.parse(fs.readFileSync(path.join(base,'npm-keys.json'))).keys;
const records = [];
const reviewedHashes = {
  '@microsoft/mxc-sdk':'416d9607c9d4652395d95c3d9c5f5605f1f2f845da1a63228bee41b7392cef49',
  koffi:'9da0daf695cfdabcdcb36f3e4d1e26456522d6c4efb53f114f83474cd5d35373',
  '@koromix/koffi-win32-x64':'53254aaefc38c53013793d915f557883412d297112898cac29f0cf81089cdd27',
  semver:'09267ad08cfe300e6790c9b8dc3db079103b4700cc465a67779b15662fe9418c',
  'node-pty':'c7517f19083ddcb05f276904680eb2b11a6b5ecab778b8e4e5685a6d645b3f60',
  'node-addon-api':'8e621f150678b183225c394c0faca7338396eb4fa620b447b88995f8990af522',
};
for (const [name, version] of [['@microsoft/mxc-sdk','1.0.1'],['koffi','3.2.1'],['@koromix/koffi-win32-x64','3.2.1'],['semver','7.7.4'],['node-pty','1.1.0'],['node-addon-api','7.1.0']]) {
  const url = `https://registry.npmjs.org/${name}/${version}`;
  const response = await fetch(url); if (!response.ok) throw Error(url);
  const m = await response.json();
  if(m.name!==name || m.version!==version || !m.dist.tarball.startsWith('https://registry.npmjs.org/')) throw Error('PACKAGE_IDENTITY');
  fs.writeFileSync(path.join(base,name.replaceAll('/','-').replace('@','')+'-registry.json'),JSON.stringify(m,null,2));
  const signatures = m.dist.signatures.map(s=>{
    const key=keys.find(k=>k.keyid===s.keyid); if(!key) throw Error('SIGNING_KEY_MISSING');
    const pem='-----BEGIN PUBLIC KEY-----\n'+key.key+'\n-----END PUBLIC KEY-----';
    const valid=crypto.verify('sha256',Buffer.from(`${name}@${version}:${m.dist.integrity}`),pem,Buffer.from(s.sig,'base64'));
    if(!valid) throw Error('REGISTRY_SIGNATURE'); return {keyid:s.keyid,valid};
  });
  if(!signatures.length) throw Error('REGISTRY_SIGNATURE_MISSING');
  const tarball=Buffer.from(await (await fetch(m.dist.tarball)).arrayBuffer());
  const integrity='sha512-'+crypto.createHash('sha512').update(tarball).digest('base64');
  if(integrity!==m.dist.integrity) throw Error('REGISTRY_INTEGRITY');
  if(crypto.createHash('sha256').update(tarball).digest('hex')!==reviewedHashes[name])throw Error('REVIEWED_PACKAGE_DIGEST_MISMATCH');
  const archive=path.join(base,`${name.replaceAll('/','-').replace('@','')}-${version}.tgz`);
  fs.writeFileSync(archive,tarball);
  records.push({name,version,url,tarball:m.dist.tarball,integrity,sha256:crypto.createHash('sha256').update(tarball).digest('hex'),signatures,dependencies:m.dependencies??{},repository:m.repository});
  fs.writeFileSync(path.join(base,'dependency-provenance.json'),JSON.stringify(records,null,2));
  if(name==='@microsoft/mxc-sdk') continue;
  const target=path.join(stage,name);fs.mkdirSync(target,{recursive:true});
  execFileSync(path.join(process.env.SystemRoot,'System32/tar.exe'),['-xzf',archive,'--strip-components=1','-C',target],{windowsHide:true});
}
console.log(JSON.stringify(records,null,2));
