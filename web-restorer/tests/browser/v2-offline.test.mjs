import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import vm from 'node:vm';

const read = path => readFileSync(new URL('../../'+path, import.meta.url),'utf8');
const worker=read('src/v2/worker.js');
const html=read('dist/2.0.0-rc.1/apate-offline-2.0.0-rc.1.html');
const digest = data=>createHash('sha256').update(data).digest('hex');
const embedded = id=>Buffer.from(html.split('id="'+id+'">')[1].split('</script>')[0],'base64');
function runtime() {
  const box=vm.createContext({TextDecoder,TextEncoder,Blob,self:{},FileReaderSync:class {
    readAsArrayBuffer(){throw new Error('synthetic I/O failure')}
  }});
  vm.runInContext(worker,box);
  return js=>vm.runInContext(js,box);
}
test('Single-file V2 contains the reviewed V1 reader, worker, and read-only wasm',()=>{
  const m=JSON.parse(read('dist/2.0.0-rc.1/manifest.json'));
  assert.equal(m.frozen,false);
  assert.equal(digest(html),m.html);
  assert.equal(digest(embedded('v1')),'b5be2a722eff23c04d7d733e28dd294a148294d1ac3d8a4fc990495bdb117754');
  assert.equal(digest(embedded('wasm')),m.wasm);
  assert.deepEqual(WebAssembly.Module.imports(new WebAssembly.Module(embedded('wasm'))),
    [{module:'host',name:'file_read',kind:'function'}]);
  assert.ok(html.includes(worker) && html.includes(read('src/v2/app.js')));
  assert.match(html,/connect-src 'none'/);
  assert.doesNotMatch(html,/\b(fetch|importScripts|sendBeacon|XMLHttpRequest|WebSocket|localStorage|indexedDB)\s*[.(]/i);
});
test('64-bit boundary is checked before conversion and read exceptions stop the operation',()=>{
  const run=runtime();
  for (const [input,code] of [['-1n',4],['1n<<64n',4],['1',17],['null',17]]) {
    assert.throws(()=>run('u64('+input+')'),x=>x===code);
  }
  assert.equal(run('u64(0xffffffffffffffffn)'),2n**64n-1n);
  assert.equal(run('file={size:9,slice(){return {}}};fileRead(0n,0,1)'),7);
});
test('ZIP budget includes UTF-8 path bytes and both headers before any plaintext read',()=>{
  const run=runtime();
  assert.throws(()=>run("pack([{dest:'设',bytes:134217728n-100n,dir:false}])"),x=>x===6);
  assert.throws(()=>run("pack([])"),x=>x===6);
  const blob=run("pack([{dest:'empty',dir:true,bytes:0n}])");
  assert.equal(blob.size,110);
});
test('Malformed path and truncated directory records never become downloads',()=>{
  const run=runtime();
  assert.throws(()=>run('parseEntries(new Uint8Array([1]))'));
  assert.throws(()=>run(`parseEntries(Uint8Array.from([...new Uint8Array(18),1,0,0,0,120,4,0,0,0,46,46,47,120]))`),x=>x===15);
});
test('U+FEFF is part of a filename. No ZIP entries may alias one another',async()=>{
  const run=runtime();
  const encode=name=>{
    const bytes=Array.from(new TextEncoder().encode(name));
    return [bytes.length,0,0,0,...bytes];
  };
  const record=(id,s)=>[id,...new Uint8Array(17),...encode(s),...encode(s)];
  const both=[...record(1,'a.txt'),...record(2,'\uFEFFa.txt')];
  const parsed=run('parseEntries(Uint8Array.from('+JSON.stringify(both)+'))');
  assert.equal(parsed[1].dest,'\uFEFFa.txt');
  const blob=run('pack(parseEntries(Uint8Array.from('+JSON.stringify(both)+')))');
  assert.ok(Buffer.from(await blob.arrayBuffer()).includes(Buffer.from('\uFEFFa.txt')));
  const duplicate=[...record(1,'a.txt'),...record(2,'a.txt')];
  assert.throws(()=>run('parseEntries(Uint8Array.from('+JSON.stringify(duplicate)+'))'),x=>x===15);
  assert.throws(()=>run("pack([{dest:'x',bytes:0n},{dest:'x',bytes:0n}])"),x=>x===15);
});
