// Run from the product root with the synthetic corpus from rc-media.py.
const {chromium}=require('playwright-core');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),http=require('node:http');
const {pathToFileURL}=require('node:url'),assert=require('node:assert/strict'),cp=require('node:child_process'),crypto=require('node:crypto');
const file=path.resolve('web-restorer/dist/velune-local/Velune.html'),cli=process.env.CLI;
const dir=path.resolve(process.argv[2]),temp=fs.mkdtempSync(path.join(os.tmpdir(),'media-web-'));
const files=fs.readdirSync(dir).filter(x=>!x.endsWith('.txt')).sort();
const secret=crypto.randomBytes(20).toString('hex');
const original=path.join(dir,'progressive.jpg');
const server=http.createServer((req,res)=>{
  if(req.url!=='/'){res.writeHead(404);res.end();return}
  res.writeHead(200,{'Content-Type':'text/html; charset=utf-8'});fs.createReadStream(file).pipe(res);
});
async function run(browser,offline) {
  const context=await browser.newContext({locale:'zh-CN',offline,acceptDownloads:true});
  const p=await context.newPage(),errors=[];
  p.on('pageerror',e=>errors.push(e.message));p.setDefaultTimeout(20000);
  const mode=offline?'file':'http';
  try{
    await p.goto(offline?pathToFileURL(file).href:'http://127.0.0.1:'+server.address().port+'/');
    await p.setInputFiles('#files',original);
    await p.fill('#secret',secret);await p.fill('#confirm',secret);
    await p.click('#submit');await p.waitForSelector('#archive');
    for(const name of [...files,'different.PNG','camera.JFIF']) {
      const input=path.join(dir,name);
      const pick=fs.existsSync(input)?input:{name,mimeType:'application/octet-stream',buffer:fs.readFileSync(original)};
      await p.setInputFiles('#cover',pick);
      await p.waitForFunction(n=>document.querySelector('#coverName').textContent===n,name);
      await p.click('#wrap');
      await p.waitForSelector('#wrapped[href^="blob:"],.error');
      if(!await p.isVisible('#wrapped'))throw Error(mode+' '+name+' '+await p.textContent('#status'));
      const [dl]=await Promise.all([p.waitForEvent('download'),p.click('#wrapped')]);
      if(typeof pick!=='string')assert(dl.suggestedFilename().toLowerCase().endsWith('.jpg'));
      const output=path.join(temp,mode+name);
      await dl.saveAs(output);
      const dest=output+'.dir';
      const r=cp.spawnSync(cli,['export','--out-dir',dest,output,'--passphrase-stdin'],{input:secret,timeout:30000});
      assert.equal(r.status,0,name);
      assert(fs.readFileSync(path.join(dest,'progressive.jpg')).equals(fs.readFileSync(original)),name);
      console.log(mode,name,'OK');
    }
    const jpg=fs.readFileSync(original);
    const video=fs.readFileSync(path.join(dir,'fast.mp4'));
    const data=Buffer.concat([jpg,video]);
    await p.setInputFiles('#cover',{name:'motion.jpg',mimeType:'image/jpeg',buffer:data});
    await p.click('#wrap');await p.waitForSelector('#still');
    assert(!await p.isVisible('#wrapped'));
    await p.click('#still');await p.waitForSelector('#wrapped');
    const [dl]=await Promise.all([p.waitForEvent('download'),p.click('#wrapped')]);
    const result=path.join(temp,mode+'-still.jpg');
    await dl.saveAs(result);
    assert(!fs.readFileSync(result).includes(video));
    const dest=result+'.dir';
    assert.equal(cp.spawnSync(cli,['export','--out-dir',dest,result,'--passphrase-stdin'],{input:secret}).status,0);
    assert(fs.readFileSync(path.join(dest,'progressive.jpg')).equals(jpg));
    console.log(mode,'motion.jpg static cover OK');
    assert.deepEqual(errors,[]);
  } finally {await context.close()}
}
(async()=>{
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  const b=await chromium.launch({channel:'chrome'});
  try{for(const offline of [false,true])await run(b,offline)}finally{await b.close()}
})().catch(e=>{console.error(e.message);process.exitCode=1}).finally(()=>{server.close();fs.rmSync(temp,{recursive:true,force:true})});
