// Run after CoverInteropTest#sevenTemplates on the isolated VeluneTest emulator.
// Transfer synthetic credentials in memory only. Keep file bytes off the console.
const {chromium}=require('playwright-core'),cp=require('node:child_process'),fs=require('node:fs'),path=require('node:path'),os=require('node:os'),assert=require('node:assert/strict'),{pathToFileURL}=require('node:url'),crypto=require('node:crypto');
const device=(...args)=>cp.execFileSync('bash',['android/scripts/emulator_adb.sh',...args],{maxBuffer:32*1024*1024,stdio:['ignore','pipe','ignore']});
const read=n=>device('exec-out','run-as','io.github.cerberus0x.velune.debug','cat','cache/cover-check/'+n);
const hash=b=>crypto.createHash('sha256').update(b).digest('hex');
const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'velune-interop-'));
(async()=>{
 assert.equal(device('shell','getprop','ro.boot.qemu.avd_name').toString().trim(),process.env.VELUNE_AVD || 'VeluneTest');
 const recovery=read('rk').toString(),pass=read('pw').toString();
 const want=hash(read('Mixed/range.bin'));
 const urls=['jpg','png','gif','mp4','mov','mkv','pdf'].map(ext=>[ext,read('copy.'+ext)]);
 for(const channel of process.argv.length>2?process.argv.slice(2):['chrome','msedge']){
  const b=await chromium.launch({channel});
  try {
   const p=await b.newPage({locale:'zh-CN',offline:true,acceptDownloads:true});
   await p.goto(pathToFileURL(path.resolve('web-restorer/dist/velune-local/Velune.html')).href+'#zh');
   for(const [ext,buffer] of urls) for(const useKey of [false,true]){
    await p.click('#open');await p.setInputFiles('#files',{name:'copy.'+ext,buffer,mimeType:'application/octet-stream'});
    if(useKey)await p.check('#key');
    await p.fill('#secret',useKey?recovery:pass);await p.click('#submit');
    await p.click('.vv-actions button:nth-child(2)');
    const [dl]=await Promise.all([p.waitForEvent('download'),p.click('#zip')]);
    const result=cp.execFileSync('python3',['-c',`import hashlib,sys,zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
 assert not z.testzip()
 assert z.read('Mixed/旅行.txt')==b'Velune'
 print(hashlib.sha256(z.read('Mixed/range.bin')).hexdigest())`,await dl.path()]).toString().trim();
    assert.equal(result,want);await dl.delete();await p.click('.vv-btn-lock');
    if(channel==='chrome'){
      const name=path.join(tmp,'source.'+ext),out=path.join(tmp,ext+Number(useKey)+'-export');
      fs.writeFileSync(name,buffer);
      cp.execFileSync(process.env.CLI,['export','--out-dir',out,name,...(useKey?['--recovery-key-env','VELUNE_KEY']:['--passphrase-stdin'])],{input:useKey?'':pass,env:{...process.env,VELUNE_KEY:useKey?recovery:''},stdio:['pipe','ignore','ignore']});
      assert.equal(hash(fs.readFileSync(path.join(out,'Mixed/range.bin'))),want);
    }
    console.log(channel,ext,useKey?'recovery':'password','Android → offline ZIP content PASS');
   }
  }finally{await b.close()}
 }
})().catch(e=>{console.error('Interop failed',e.name,e.stack?.split('\n').filter(x=>x.includes('velune-interop.cjs:')).slice(-1));process.exitCode=1}).finally(()=>fs.rmSync(tmp,{recursive:true,force:true}));
