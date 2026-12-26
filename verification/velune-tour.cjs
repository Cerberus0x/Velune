const {chromium}=require('playwright-core'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os'),{pathToFileURL}=require('node:url');
const base=process.env.SITE||"http://127.0.0.1:4188/";
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'tour-'));
async function run(channel){
 const b=await chromium.launch({channel});
 try{
 const c=await b.newContext({locale:'zh-CN',reducedMotion:'reduce'}),p=await c.newPage(),errors=[];
 p.on('pageerror',e=>errors.push(e.message));p.on('request',r=>{if(/^https?:/.test(r.url())&&!r.url().startsWith(base))errors.push('external')});
 p.setDefaultTimeout(12000);
 const click=s=>p.locator(s).first().click(),show=s=>p.waitForSelector(s),fit=async()=>assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
 const pic=async(s,n)=>{if(channel==='chrome'){await p.locator(s).screenshot({path:path.join(dir,n+'.jpg'),animations:'disabled'})}};
 for (const loc of ['','en/']){
  await p.goto(base+loc);await show('.vh-phone');await p.evaluate(()=>document.fonts.ready);
  assert((await p.locator('.hero .primary').getAttribute('href')).endsWith('.apk'));
  for(const w of [1440,800,601,520,390,320]){
    await p.setViewportSize({width:w,height:900});await fit();
    if(!loc&&[1440,390].includes(w)){
      await pic('.hero','hero'+w);await pic('#proof','phone'+w);await pic('#relay','relay'+w);
    }
    if(loc&&w===320)await pic('#proof','en320');
  }
  await p.setViewportSize({width:1220,height:850});
  for(let i=0;i<4;i++){await p.locator('.steps button').nth(i).click();await p.locator('.vh-phone').click();assert.equal(await p.locator('.steps button').nth((i+1)%4).getAttribute('aria-pressed'),'true')}
  assert.equal(await p.locator('.vh-toggle,.device').count(),0);
  for(let i=0;i<3;i++){
   await p.locator('.vh-switch button').nth(i).click();
   if(i===1)await p.locator('.vh-origin video').evaluate(async v=>{v.muted=true;await v.play();v.pause()});
   await click('.vh-play');await show(['.vh-caption','.vh-window video','.vh-journal'][i]);
   if(i===1)await p.locator('.vh-window video').evaluate(async v=>{await v.play();v.pause()});
   assert.equal((await p.locator('.vh-destination .vh-label').innerText()).trim(),['Moonrise.webp','Twilight.mp4','Journal.txt'][i]);if(!loc&&i===0)await pic('#relay','opened');
   const url=await p.locator('.vh-links a').first().getAttribute('href');
   assert(url.endsWith(loc?'&en':'&zh'));
  }
  await click('.hero .ai');await show('dialog');await p.keyboard.press('Escape');
  await click('.download-link');await show('.offline');await fit();
 }
 await p.goto(base+'#download');const [dl]=await Promise.all([p.waitForEvent('download'),click('.offline [download]')]);
 const f=path.join(dir,channel+'.html');await dl.saveAs(f);assert(fs.readFileSync(f).equals(fs.readFileSync('web-restorer/dist/velune-local/Velune.html')));
 await c.setOffline(true);
 for(const [idx,id] of ['trip','trip&film','trip&paper'].entries()){
  await p.goto('about:blank');await p.goto(pathToFileURL(f).href+'#'+id+'&zh');await show('#journey');
  assert.equal(await p.locator('#choices button').nth(idx).getAttribute('aria-pressed'),'true');
  if(idx===1)await p.locator('#movie').evaluate(async v=>{await v.play();v.pause()});
  await click('#discover');await show('#album');assert.equal(await p.locator('#album button').count(),5);
  await click('.vv-actions button');await p.getByText('全部内容已核对').waitFor();if(idx===0)await pic('#space','trip-result');
  await click('#practice');await show('#chosen');assert.equal(await p.locator('#items li').count(),4);
  const pw=require('node:crypto').randomUUID();await p.fill('#secret',pw);await p.fill('#confirm',pw);await click('#submit');await show('#archive');await click('#finish');
 }
 assert.deepEqual(errors,[]);console.log(channel,'2 locales x 6 widths, cards, no screenshot toggle, relay, offline exact, 3 samples, practice PASS');
 }finally{await b.close()}
}
(async()=>{for(const channel of ['chrome','msedge'])await run(channel)})().catch(e=>{console.error(e.message.slice(0,440),e.stack.split('\n').filter(l=>l.includes('tour.cjs')));process.exitCode=1}).finally(()=>fs.rmSync(dir,{force:true,recursive:true}));
