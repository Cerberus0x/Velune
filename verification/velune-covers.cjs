// Synthetic browser regression, including actual previews, a custom cover and the save links.
const {chromium}=require('playwright-core'), assert=require('node:assert/strict'),fs=require('node:fs'),crypto=require('node:crypto');
(async()=>{
for(const channel of ['chrome','msedge']){
 const browser=await chromium.launch({channel});
 try{
  const p=await browser.newPage({locale:'zh-CN',viewport:{width:390,height:844}});
  await p.goto(process.env.URL);
  await p.setInputFiles('#files',{name:'sample.txt',mimeType:'text/plain',buffer:Buffer.from('Velune')});
  const pw=crypto.randomUUID();
  await p.fill('#secret',pw);await p.fill('#confirm',pw);await p.check('#key');await p.click('#submit');
  for(const id of ['appearance','custom','wrap','archive','keyJump'])await p.waitForSelector('#'+id);
  await p.click('#keyJump');assert(await p.locator('#copyKey').isVisible());
  const formats=p.locator('#formats button');assert.equal(await formats.count(),7);
  for(const ext of ['jpg','png','gif','mp4','mov','mkv','pdf']){
   await formats.getByText(ext.toUpperCase(),{exact:true}).click();
   await p.waitForFunction(()=>{const m=document.querySelector('#coverPreview img,#coverPreview video');return m&&(m.naturalWidth>0||m.videoWidth>0)});
   assert(!await p.locator('#wrapped').isVisible());await p.click('#wrap');
   await p.waitForSelector('#wrapped[href^="blob:"]');
   const [download]=await Promise.all([p.waitForEvent('download'),p.click('#wrapped')]);
   assert.equal(download.suggestedFilename(),'Velune.'+ext);assert(fs.statSync(await download.path()).size>0);
  }
  const [picker]=await Promise.all([p.waitForEvent('filechooser'),p.click('#custom')]);
  await picker.setFiles('web-restorer/src/velune/assets/covers/moon.jpg');
  await p.waitForSelector('#coverPreview.customCover img');assert(!await p.locator('#wrapped').isVisible());
  for(const width of [320,390,829]){await p.setViewportSize({width,height:840});assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth))}
  await p.click('#finish');assert.equal(await p.locator('#coverPreview *').count(),0);assert.equal(await p.locator('#keyText').innerText(),'');
  console.log(channel,'7 previews and downloads, key, custom selection, lock and responsive layout PASS');
 } finally{await browser.close()}
}
})().catch(e=>{console.error(e.message.slice(0,250));process.exitCode=1});
