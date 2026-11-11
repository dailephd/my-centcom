// Static byte inspection only: never loads inspected native images.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
const root=path.resolve(import.meta.dirname,'../..');
export const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
export function inventory(dir) {
  const entries=[];
  const walk=p=>{for(const n of fs.readdirSync(p).sort()){
    const f=path.join(p,n),s=fs.lstatSync(f); if(s.isSymbolicLink()||s.nlink>1)throw Error('ALIAS');
    if(s.isDirectory())walk(f);else if(s.isFile())entries.push({path:path.relative(dir,f).replaceAll('\\','/'),bytes:s.size,sha256:sha(fs.readFileSync(f))});
  }};walk(dir);return entries;
}
function pe(file) {
  const b=fs.readFileSync(file),p=b.readUInt32LE(60);if(b.toString('ascii',p,p+4)!=='PE\0\0')throw Error('NOT_PE');
  const count=b.readUInt16LE(p+6),optional=p+24,magic=b.readUInt16LE(optional),sections=[];
  const sec=optional+b.readUInt16LE(p+20);
  for(let i=0;i<count;i++){let s=sec+i*40;sections.push({va:b.readUInt32LE(s+12),size:Math.max(b.readUInt32LE(s+8),b.readUInt32LE(s+16)),raw:b.readUInt32LE(s+20)});}
  const off=r=>{const s=sections.find(s=>r>=s.va&&r<s.va+s.size);if(!s)throw Error('BAD_RVA');return s.raw+r-s.va;};
  const strings=r=>{const o=off(r);return b.toString('ascii',o,b.indexOf(0,o));};
  const rva=b.readUInt32LE(optional+(magic===0x20b?112:96)+8),imports=[];
  if(rva){for(let d=off(rva);b.readUInt32LE(d+12);d+=20)imports.push(strings(b.readUInt32LE(d+12)));}
  return {path:path.relative(root,file).replaceAll('\\','/'),machine:b.readUInt16LE(p+4).toString(16),sha256:sha(b),imports};
}
if(process.argv[1]&&path.resolve(process.argv[1])===import.meta.filename){
  const tool=path.join(root,'.switchyard-dev/tools/sw087'),files=inventory(tool);
  fs.writeFileSync(path.join(root,'.switchyard-dev/cache/sw087/reviewed-tree.json'),JSON.stringify(files,null,2));
  const targets=['sdk/package/bin/x64/mxc_ffi.dll','sdk/package/bin/x64/wxc-exec.exe','sdk/package/node_modules/@koromix/koffi-win32-x64/win32_x64/koffi.node','node-v24.21.0-win-x64/node.exe'];
  const images=targets.map(f=>pe(path.join(tool,f)));
  fs.writeFileSync(path.join(root,'.switchyard-dev/cache/sw087/pe-imports.json'),JSON.stringify(images,null,2));
  console.log(JSON.stringify({files:files.length,treeSha256:sha(JSON.stringify(files)),images},null,2));
}
