const {chromium}=require('playwright-core'),fs=require('node:fs'),os=require('node:os'),path=require('node:path'),{pathToFileURL}=require('node:url'),assert=require('node:assert/strict'),crypto=require('node:crypto'),cp=require('node:child_process');
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'velune-bounds-')),dest=n=>path.join(dir,n),password=crypto.randomUUID();
const file=path.resolve('web-restorer/dist/velune-local/Velune.html');
async function main(channel){
 const b=await chromium.launch({channel});
 try{
 const c=await b.newContext({offline:true,locale:'zh-CN'}),p=await c.newPage();
 p.setDefaultTimeout(60000);await p.goto(pathToFileURL(file).href+'#zh');
 const click=s=>p.locator(s).first().click(),show=s=>p.waitForSelector(s);
 const add=async()=>{await p.fill('#secret',password);await p.fill('#confirm',password);await click('#submit')};
 const save=async(s,n)=>{const [d]=await Promise.all([p.waitForEvent('download'),click(s)]);await d.saveAs(dest(n));return dest(n)};
 const name=dest(channel);fs.mkdirSync(name);fs.mkdirSync(name+'/empty');fs.writeFileSync(name+'/sample.txt','Keep me');
 const session=await c.newCDPSession(p);
 const drop=async files=>{
   const box=await p.locator('#drop').boundingBox();
   for(const type of ['dragEnter','dragOver','drop'])await session.send('Input.dispatchDragEvent',{type,x:box.x+20,y:box.y+20,data:{items:[],files,dragOperationsMask:1}});
 };
 await drop([name]);await show('#chosen');assert((await p.innerText('#items')).includes('empty'));
 await add();await show('#archive');const ar=await save('#archive','dirs'+channel);
 await click('#finish');await drop([ar]);await show('#chosen');await p.fill('#secret',password);await click('#submit');await show('#space');
 await click('.vv-actions button:nth-child(2)');await show('#zip');const zip=await save('#zip',channel+'.zip');
 cp.execFileSync('python3',['-c',"import sys,zipfile;z=zipfile.ZipFile(sys.argv[1]);assert sys.argv[2]+'/empty/' in z.namelist();assert z.read(sys.argv[2]+'/sample.txt')==b'Keep me'",zip,channel]);
 await click('.vv-btn-lock');await click('#create');
 const sparse=dest(channel+'.bin');fs.writeFileSync(sparse,Buffer.from('test'));fs.truncateSync(sparse,129*1048576);
 await p.setInputFiles('#files',sparse);await show('.error');assert(!await p.isVisible('#archive'));
 fs.truncateSync(sparse,128*1048576);await p.setInputFiles('#files',sparse);await add();await show('.error');assert(!await p.isVisible('#archive'));
 await click('#remove');fs.truncateSync(sparse,127*1048576);await p.setInputFiles('#files',sparse);await add();await show('#archive');
 const big=await save('#archive',channel+'.velune');assert(fs.statSync(big).size>127*1048576);
 assert.equal(cp.spawnSync(process.env.CLI,['verify','--passphrase-env','TEST_PW',big,'--json'],{env:{...process.env,TEST_PW:password}}).status,0);
 await click('#finish');await p.setInputFiles('#files',big);await p.fill('#secret',password);await click('#submit');await show('#space');await click('.vv-actions button');await p.getByText('全部内容已核对').waitFor();
 await p.evaluate(()=>{Object.defineProperty(document,'hidden',{value:true,configurable:true});document.dispatchEvent(new Event('visibilitychange'));delete document.hidden});
 assert.equal(await p.locator('.vv').count(),0);assert.equal(await p.inputValue('#secret'),'');
 const probe=await p.evaluate(async()=>{
  const source='FileReaderSync.prototype.readAsArrayBuffer=()=>{throw 7};\n'+document.getElementById('worker').textContent;
  const w=new Worker('data:text/javascript;charset=utf-8,'+encodeURIComponent(source));
  const wasm=Uint8Array.from([0,97,115,109,1,0,0,0]);
  return await new Promise((resolve,reject)=>{w.onerror=()=>reject('worker');w.onmessage=({data})=>{w.terminate();resolve(data.code)};w.postMessage({op:'derive',file:new Blob([new Uint8Array(16777217)]),secret:new Uint8Array(1).buffer,wasm})});
 });
 assert.equal(probe,10);
 console.log(channel,'directory drag incl. empty folder, file drop, 129/128 MiB refusal, 127 MiB create + CLI + Web verify, background lock, isolated reader failure PASS');
 }finally{await b.close()}
}
(async()=>{for(const c of ['chrome','msedge'])await main(c)})().catch(e=>{console.error(e.message?.slice(0,360),e.stack?.split('\n').filter(l=>l.includes('bounds.cjs')));process.exitCode=1}).finally(()=>fs.rmSync(dir,{recursive:true,force:true}));
