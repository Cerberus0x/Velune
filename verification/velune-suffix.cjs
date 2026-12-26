// Run from the product root after installing debug and androidTest on an isolated
// emulator. CLI, OLD_CLI and SITE_CLIENT point to real local build outputs.
const {chromium}=require('playwright-core');
const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),cp=require('node:child_process');
const assert=require('node:assert/strict'),crypto=require('node:crypto'),http=require('node:http');
const {pathToFileURL}=require('node:url');
const {CLI,OLD_CLI,SITE_CLIENT,VELUNE_AVD}=process.env;
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'velune-interop-'));
const file=n=>path.join(dir,n), sample=crypto.randomBytes(131079), pass=crypto.randomBytes(18).toString('hex');
const pkg='io.github.cerberus0x.velune.debug', cache='cache/suffix-check';
const adb=(...args)=>cp.execFileSync('bash',['android/scripts/emulator_adb.sh',...args],{stdio:['ignore','pipe','ignore']});
const device=(...args)=>adb('shell','run-as',pkg,...args).toString().trim();
const send=(name,bytes)=>cp.execFileSync('bash',['android/scripts/emulator_adb.sh','exec-in','run-as',pkg,'sh','-c','cat > '+cache+'/'+name],{input:bytes,stdio:['pipe','ignore','ignore']});
const instrument=method=>{
 const out=adb('shell','am','instrument','-w','-e','class','com.apate.android.vault.SuffixInteropTest#'+method,pkg+'.test/androidx.test.runner.AndroidJUnitRunner').toString();
 assert(out.includes('OK (1 test)')&&!out.includes('I\n'),method);
};
const cmd=(tool,...args)=>cp.spawnSync(tool,[...args,'--passphrase-stdin'],{cwd:dir,input:pass}).status;
const download=async(p,id)=>{const [dl]=await Promise.all([p.waitForEvent('download'),p.click(id)]);return dl};
const local=path.resolve('web-restorer/dist/velune-local/Velune.html');
const server=http.createServer((req,res)=>{
 if(req.url!=='/app/Velune.html')return res.writeHead(404).end();
 res.setHeader('Content-Type','text/html; charset=utf-8');
 fs.createReadStream(path.join(SITE_CLIENT,'app/Velune.html')).pipe(res);
});
let browser,ownsCache=false,step='start';
(async()=>{
 assert(VELUNE_AVD && adb('shell','getprop','ro.boot.qemu.avd_name').toString().trim()===VELUNE_AVD);
 assert(fs.readFileSync(local).equals(fs.readFileSync(path.join(SITE_CLIENT,'app/Velune.html'))));
 fs.writeFileSync(file('sample.bin'),sample);
 step='old and new CLI';
 assert.equal(cmd(OLD_CLI,'create','--out','old.apate','sample.bin'),0);
 assert.equal(cmd(CLI,'create','sample.bin'),0);
 const first=fs.readFileSync(file('Velune.velune'));
 assert.notEqual(cmd(CLI,'create','sample.bin'),0);
 assert(first.equals(fs.readFileSync(file('Velune.velune'))));
 fs.renameSync(file('Velune.velune'),file('cli.velune'));
 assert.equal(cmd(OLD_CLI,'verify','cli.velune'),0);
 console.log('Previous CLI output, default .velune, collision and reverse read PASS');
 step='Android create';
 device('mkdir',cache);ownsCache=true;
 send('sample.bin',sample);send('pw',pass);
 assert.equal(device('stat','-c','%s',cache+'/sample.bin'),String(sample.length));
 instrument('createStandard');
 fs.writeFileSync(file('android.velune'),adb('exec-out','run-as',pkg,'cat',cache+'/android.velune'));
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 browser=await chromium.launch({channel:'chrome'});
 const open=async kind=>{
  const offline=kind==='offline';
  const p=await browser.newPage({offline,locale:offline?'en-US':'zh-CN',acceptDownloads:true});
  p.setDefaultTimeout(15000);
  await p.goto(offline?pathToFileURL(local).href+'#en':'http://127.0.0.1:'+server.address().port+'/app/Velune.html#zh');
  return p;
 };
 for(const kind of ['web','offline']){
  step='create '+kind;
  const p=await open(kind);
  await p.setInputFiles('#files',file('sample.bin'));
  await p.fill('#secret',pass);await p.fill('#confirm',pass);await p.click('#submit');
  const dl=await download(p,'#archive');
  assert.equal(dl.suggestedFilename(),'Velune.velune');
  await dl.saveAs(file(kind+'.velune'));await p.close();
  console.log(kind,'download name PASS');
 }
 const names=['android.velune','cli.velune','web.velune','offline.velune','old.apate'];
 for(const name of names){
  step='CLI export '+name;
  if(name!=='android.velune')send(name,fs.readFileSync(file(name)));
  assert.equal(cmd(CLI,'export','--out-dir','out-'+name,name),0);
  assert(sample.equals(fs.readFileSync(file('out-'+name+'/sample.bin'))));
 }
 console.log('CLI exact export 5/5');
 step='Android readAll';instrument('readAll');console.log('Android exact export 5/5');
 for(const kind of ['web','offline']){
  const p=await open(kind);
  for(const name of names){
   step=kind+' export '+name;
   await p.click('#open');await p.setInputFiles('#files',file(name));
   await p.fill('#secret',pass);await p.click('#submit');
   await p.click('.vv-actions button:nth-child(2)');
   const dl=await download(p,'#zip');
   const result=cp.execFileSync('python3',['-c',"import sys,zipfile;z=zipfile.ZipFile(sys.argv[1]);assert z.namelist()==['sample.bin'];sys.stdout.buffer.write(z.read('sample.bin'))",await dl.path()]);
   assert(result.equals(sample));await dl.delete();await p.click('.vv-btn-lock');
  }
  console.log(kind,'exact ZIP export 5/5');await p.close();
 }
})().catch(e=>{console.error('Failed:',step,e.name,e.stack?.split('\n').filter(s=>s.includes('velune-suffix.cjs:')).slice(-2));process.exitCode=1})
.finally(async()=>{server.close();await browser?.close();fs.rmSync(dir,{recursive:true,force:true});if(ownsCache)device('rm','-r',cache)});
