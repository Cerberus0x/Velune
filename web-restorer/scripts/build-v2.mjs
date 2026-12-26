import {execFileSync} from 'node:child_process';
import {readFileSync, mkdirSync, writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {join} from 'node:path';
import {homedir} from 'node:os';
const root=fileURLToPath(new URL('../', import.meta.url));
const core=join(root,'../core');
const read=p=>readFileSync(join(root,p));
const hash=b=>createHash('sha256').update(b).digest('hex');
const lab = process.env.APATE_LF_LAB === '1';
const tag=lab ? '2.0.0-lf-lab' : '2.0.0-rc.1', path=join(root,'dist',tag);
const legacy=read('dist/1.0.0-rc.1/apate-v1-restorer-offline-1.0.0-rc.1.html');
if(hash(legacy)!=='b5be2a722eff23c04d7d733e28dd294a148294d1ac3d8a4fc990495bdb117754')throw new Error('Unrecognized V1 build');
// Keep panic locations useful without embedding a developer's home directory.
const registry=process.env.CARGO_HOME || join(homedir(),'.cargo');
const flags=process.env.CARGO_ENCODED_RUSTFLAGS?.split('\x1f') ??
  (process.env.RUSTFLAGS||'').split(/\s+/).filter(Boolean);
flags.push(`--remap-path-prefix=${registry}=/cargo`,`--remap-path-prefix=${core}=/apate/core`);
const env={...process.env,CARGO_ENCODED_RUSTFLAGS:flags.join('\x1f')};
execFileSync('cargo',['build','--release','--locked','-p','apate-wasm',...(lab ? ['--features','lf-lab'] : []),'--target','wasm32-unknown-unknown'],{cwd:core,env,stdio:'inherit'});
const wasm=readFileSync(join(process.env.CARGO_TARGET_DIR||join(core,'target'),'wasm32-unknown-unknown/release/apate_wasm.wasm'));
if(registry.length>3 && wasm.includes(Buffer.from(registry)))throw new Error('Local Cargo path in WASM');
const imports=WebAssembly.Module.imports(new WebAssembly.Module(wasm));
if(imports.length!==1||imports[0].module!=='host'||imports[0].name!=='file_read')throw new Error('Unexpected runtime imports');
let html=read('src/v2/shell.html').toString();
if (lab) {
  html=html .replaceAll('选择 .apate 副本','选择备份文件').replaceAll('Choose an .apate copy','Choose a backup').replace('0.1 CANDIDATE','0.1 CANDIDATE · LF LAB')
    .replace('<div class="intro">','<div class="intro"><p data-en="Always send the original file through cloud storage or chat. Keep your separate .apate backup.">用网盘或聊天软件传文件时，务必选择原件传输。请保留独立备份</p><p data-en="Sample files only · .apate, MP4, PNG, JPEG, GIF, MOV, MKV and PDF. Cover content and file details are public. Anyone can extract the attachment from MKV and PDF.">仅用示例文件 · .apate、MP4、PNG、JPEG、GIF、MOV、MKV、PDF。封面和文件信息公开可见，MKV 和 PDF 中的附件可被提取</p>');
}
for(const [key,source] of Object.entries({LEGACY:legacy.toString('base64'),WASM:wasm.toString('base64'),WORKER:read('src/v2/worker.js').toString(),APP:lab ? read('src/v2/app.js').toString().replace("  15:tr(", "  13:tr('没找到备份，请换用原件或独立备份','No backup found. Choose the original file or your separate .apate backup.'),\n  15:tr(").replaceAll('选择 .apate 副本','选择备份文件').replaceAll('Choose an .apate copy','Choose a backup') : read('src/v2/app.js').toString()})){
 if(/<\/script/i.test(source))throw new Error('Inline script closing tag');
 html=html.replace('__'+key+'__',()=>source);
}
if(/\b(fetch|importScripts|sendBeacon|XMLHttpRequest|WebSocket)\s*\(|<(script|link)\b[^>]*\s(src|href)\s*=/i.test(html))throw new Error('Network dependency');
mkdirSync(path,{recursive:true});
const name='apate-offline-'+tag+'.html';
writeFileSync(join(path,name),html);
writeFileSync(join(path,'SHA256SUMS'),hash(html)+'  '+name+'\n');
writeFileSync(join(path,'manifest.json'),JSON.stringify({version:tag,format:'0.1-candidate',frozen:false,legacy:hash(legacy),wasm:hash(wasm),html:hash(html),maxZip:134217728},null,2)+'\n');
console.log(name,hash(html));
