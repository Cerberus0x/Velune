const {chromium}=require('playwright-core'),fs=require('node:fs'),os=require('node:os'),path=require('node:path'),{pathToFileURL}=require('node:url'),assert=require('node:assert/strict'),cp=require('node:child_process'),crypto=require('node:crypto');
const file=path.resolve('web-restorer/dist/velune-local/Velune.html'),cli=process.env.CLI;
const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'velune-test-'));
const pass=crypto.randomBytes(18).toString('hex')+' 海风 ';
const digest=f=>crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');
async function run(channel,url,offline){
 const b=await chromium.launch({channel}),context=await b.newContext({offline,locale:'zh-CN',acceptDownloads:true});
 const p=await context.newPage(),errors=[];
 const base=path.join(tmp,channel+(offline?'file':'web'));fs.mkdirSync(base);
 const dest=n=>path.join(base,n);
 p.setDefaultTimeout(18000);
 p.on('request',r=>{if(/^https?:/.test(r.url())&&r.url().split('#')[0]!==url.split('#')[0])errors.push('network')});
 p.on('pageerror',e=>errors.push(e.message.slice(0,80)));p.on('console',m=>{if(m.type()==='error')errors.push(m.text().slice(0,85))});
 const click=s=>p.locator(s).first().click();
 const save=async(s,n)=>{const [dl]=await Promise.all([p.waitForEvent('download'),click(s)]);if(s==='#archive')assert.equal(dl.suggestedFilename(),'Velune.velune');await dl.saveAs(dest(n));return dest(n)};
 const expect=async s=>p.waitForSelector(s);
 const unlock=async(f,x,k=false)=>{
  await click('#open');await p.setInputFiles('#files',f);if(k)await p.check('#key');await p.fill('#secret',x);await click('#submit');
 };
 const scan=async()=>{await expect('#space');await click('.vv-actions button');await expect('#status:not(:empty)');await p.getByText('全部内容已核对').waitFor()};
 const testZip=(f,n)=>cp.execFileSync('python3',['-c',`import sys,zipfile
z=zipfile.ZipFile(sys.argv[1])
assert z.testzip()==None
assert len(z.namelist())==int(sys.argv[2]),z.namelist()
if len(z.namelist())==4:
 assert z.read('Trip/照片/月升.txt')=='月升'.encode()*77777
 assert z.read('Trip/zero.bin')==b''`,f,''+n]);
 try{
 await p.goto(url);await expect('#create');
 fs.mkdirSync(dest('Trip/照片'),{recursive:true});fs.writeFileSync(dest('Trip/照片/月升.txt'),'月升'.repeat(77777));fs.writeFileSync(dest('Trip/zero.bin'),'');
 await p.setInputFiles('#dirs',dest('Trip'));await p.fill('#secret',pass);await p.fill('#confirm','different');await click('#submit');await expect('.error');await p.fill('#confirm',pass);await p.check('#key');await click('#submit');await expect('#archive');
 const key=await p.locator('#keyText').innerText();assert.equal(key.length,74);
 const plain=await save('#archive','Trip.velune');await click('#appearanceLabel');
 const list=[plain];
 for(const k of ['jpg','png','gif','mp4','mov','mkv','pdf']){
  await p.getByRole('button',{name:k.toUpperCase(),exact:true}).click();await click('#wrap');await expect('#wrapped');
  list.push(await save('#wrapped','out.'+k));
 }
 await p.setInputFiles('#cover',{name:'bad.jpg',mimeType:'image/jpeg',buffer:Buffer.from('hello world')});await expect('.error');assert(await p.isDisabled('#wrap'));assert.equal(await p.locator('#wrapped').isVisible(),false);assert.equal(digest(await save('#archive','again.velune')),digest(plain));
 await p.setInputFiles('#cover','web-restorer/src/velune/assets/covers/moon.png');await click('#wrap');await expect('#wrapped');list.push(await save('#wrapped','custom.png'));await click('#finish');assert.equal(await p.locator('#keyText').textContent(),'');
 for(const f of list){
   for(const k of [false,true]){
    const opts=k?['--recovery-key-env','TEST_RK']:['--passphrase-env','TEST_PW'];
    const out=dest('extracted-'+path.basename(f)+Number(k));
    const r=cp.spawnSync(cli,f===plain?['verify',...opts,f,'--json']:['export','--out-dir',out,...opts,f,'--json'],{env:{...process.env,TEST_RK:key,TEST_PW:pass}});
    assert.equal(r.status,0,'CLI '+path.basename(f)+' '+r.status);if(f!==plain)assert.equal(digest(dest('Trip/照片/月升.txt')),digest(path.join(out,'Trip/照片/月升.txt')));
   }
   await unlock(f,pass);await scan();await click('.vv-btn-lock');
 }
 console.log(channel,offline?'file':'web','9 outputs, CLI password + recovery and browser verification pass');
 await unlock(plain,key,true);await scan();await click('.vv-actions button:nth-child(2)');await expect('#zip');testZip(await save('#zip','all.zip'),4);
 await p.fill('.vv-searchin','月升');await p.locator('.vv-row input').first().check();await click('.vv-btn-primary');await expect('#zip');testZip(await save('#zip','selected.zip'),1);
 await p.locator('.vv-row input').first().uncheck();assert.equal(await p.locator('#zip').getAttribute('href'),null);
 await p.evaluate(()=>window.dispatchEvent(new Event('pagehide')));await expect('#start');assert.equal(await p.locator('#zip').getAttribute('href'),null);assert.equal(await p.locator('.vv').count(),0);
 await unlock(plain,pass+'x');await expect('.error');assert.equal(await p.locator('#space').isVisible(),false);
 const bad=fs.readFileSync(plain);bad[bad.length-1]^=1;fs.writeFileSync(dest('broken.velune'),bad);
 await unlock(dest('broken.velune'),pass);await expect('#space');await click('.vv-actions button:nth-child(2)');await expect('.error');assert.equal(await p.locator('#zip').getAttribute('href'),null);
 await click('#trip');await click('#discover');await scan();
 const button=p.locator('.vv-row .vv-act').first();
 await button.focus();await p.keyboard.press('Enter');await expect('#preview');await p.keyboard.press('Escape');await p.waitForSelector('#preview',{state:'hidden'});
 assert(await button.evaluate(el=>document.activeElement===el),'preview focus lost');

 for(const [i,media] of ['img','img','video','pre','img'].entries()){
   await p.locator('#album button').nth(i).click();await expect('#media '+media);
   if(media==='img')await p.locator('#media img').evaluate(img=>img.decode());
   if(media==='video')await p.locator('#media video').evaluate(async v=>{v.muted=true;await v.play();v.pause()});
   await click('#close');
 }
 await p.setViewportSize({width:390,height:844});await p.screenshot({path:path.join(tmp,'space-mobile.jpg'),fullPage:true});
 for(const width of [320,390,768,1200]){
  await p.setViewportSize({width,height:844});assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
 }
 await click('.vv-actions button:nth-child(2)');await expect('#zip');testZip(await save('#zip','album.zip'),6);await click('.vv-btn-lock');
 await click('#legacy');await click('#oldCreate');await p.setInputFiles('#source',dest('Trip/照片/月升.txt'));await p.setInputFiles('#mask','web-restorer/src/velune/assets/covers/moon.jpg');await click('#disguise');
 const legacy=await save('#masked','legacy.jpg');assert(fs.statSync(legacy).size>466662);
 await p.setInputFiles('#oldInput',legacy);await click('#oldRestore');await expect('#unmasked');
 assert.equal(digest(await save('#unmasked','restore.txt')),digest(dest('Trip/照片/月升.txt')));
 await p.setInputFiles('#oldInput',{name:'broken',mimeType:'text/plain',buffer:Buffer.from('x')});await click('#oldRestore');await expect('.error');assert(!await p.locator('#unmasked').isVisible());
 await click('#oldBack');await click('#create');await p.setInputFiles('#files',dest('Trip/照片/月升.txt'));await p.fill('#secret',pass);await p.fill('#confirm',pass);await click('#submit');await click('#cancel');await expect('#start');assert(!await p.locator('#archive').isVisible());
 assert.deepEqual(errors,[]);console.log(channel,'ZIP, search, selection, pagehide, bad password, changed copy, cover failure, preview, V1, cancel, no network PASS');
 }catch(e){console.error('stage',channel, (await p.locator('#status').textContent()).slice(0,100),errors);throw e}
 finally{await b.close()}
}
(async()=>{for(const c of process.argv.slice(2))await run(c,process.env.URL||pathToFileURL(file).href,!process.env.URL)})().catch(e=>{console.error(e.message.slice(0,600),e.stack.split('\n').filter(x=>x.includes('roundtrip')).slice(-3));process.exitCode=1}).finally(()=>fs.rmSync(tmp,{recursive:true,force:true}));
