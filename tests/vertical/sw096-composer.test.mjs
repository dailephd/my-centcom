import { it } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { buildSync } from 'esbuild';
import { chromium } from 'playwright';
import { editorBundle, editorPageHtml } from '../fixtures/pmRealEditor.mjs';

const root=process.cwd();
const src=buildSync({entryPoints:['apps/extension/src/content/secureInsert.ts'],bundle:true,write:false,format:'iife',globalName:'adapter',logLevel:'silent'}).outputFiles[0].text;
it('SW096 compiled insertion: stable textarea fidelity, asynchronous rejection, focus loss and concurrent user edits are never false success or erased', {timeout:60000}, async()=>{
 const browser=await chromium.launch({executablePath:path.join(root,'.switchyard-dev/tools/browsers/chromium-1194/chrome-win/chrome.exe'),headless:true});
 try{
  const page=await browser.newPage();
  const mount=async(pm=false)=>{await page.setContent(pm?editorPageHtml():'<textarea id="prompt-textarea"></textarea><button id="other">Other</button>');if(pm){await page.addScriptTag({content:editorBundle()});await page.evaluate(()=>{const h=document.createElement('div');document.getElementById('slot').append(h);window.mountEditor(h,{mode:'normal'});const b=document.createElement('button');b.id='other';document.body.append(b);});}await page.addScriptTag({content:src});await page.evaluate(()=>window.__centcomDocNonce='n');};
  const insert=text=>page.evaluate(t=>window.adapter.insertInPage(t,'n'),text);
  const rich='  spaces\tand Unicode 世界 🚀\n```js\n  const x = 1;\n```\n\n';
  for(const text of[rich,'x'.repeat(60000)]){await mount();const r=await insert(text);assert.equal(r.ok,true);assert.equal(r.readback,text);assert.equal(await page.inputValue('textarea'),text);assert.equal((await insert(text)).code,'COMPOSER_NOT_EMPTY');}
  await mount();assert.equal((await insert('a\r\nb')).code,'COMPOSER_UNSUPPORTED');assert.equal(await page.inputValue('textarea'),'');
  await mount();await page.evaluate(()=>document.querySelector('textarea').addEventListener('input',()=>setTimeout(()=>{document.querySelector('textarea').value='framework replacement';},150),{once:true}));assert.equal((await insert('candidate')).code,'READBACK_MISMATCH');assert.equal(await page.inputValue('textarea'),'framework replacement');
  for(const pm of[false,true]){await mount(pm);await page.evaluate(()=>{setTimeout(()=>document.getElementById('other').focus(),150);});const r=await insert(rich);assert.equal(r.code,'READBACK_MISMATCH');assert.equal(r.restored,false);assert.equal(await page.evaluate(()=>document.activeElement.id),'other');assert.equal(await page.evaluate(pm=>pm?window.editorText():document.querySelector('textarea').value,pm),rich);}
  await mount(true);await page.evaluate(t=>{window.pending=window.adapter.insertInPage(t,'n');},rich);await page.waitForTimeout(100);await page.keyboard.insertText('USER');const interrupted=await page.evaluate(()=>window.pending);assert.equal(interrupted.ok,false);assert.equal(interrupted.restored,false);assert.ok((await page.evaluate(()=>window.editorText())).endsWith('USER'));
 }finally{await browser.close();}
});
