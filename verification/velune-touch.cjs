const {chromium}=require('playwright-core'), assert=require('node:assert/strict');
(async()=>{for(const channel of ['chrome','msedge']){
 const b=await chromium.launch({channel});try{
 const c=await b.newContext({hasTouch:true,isMobile:true,locale:'zh-CN',viewport:{width:390,height:844}});
 const p=await c.newPage(),issues=[];p.setDefaultTimeout(10000);p.on('pageerror',err=>issues.push(err.message));
 await p.goto((process.env.SITE||'http://127.0.0.1:4188/')+'#proof');
 const tap=s=>p.locator(s).first().tap();
 await tap('.vh-phone');assert.equal(await p.getAttribute('.vh-phone','data-step'),'1');
 assert.equal(await p.locator('.vh-toggle,.device').count(),0);
 await p.locator('input[type=range]').tap({position:{x:50,y:70}});assert(+await p.inputValue('input[type=range]')<35);
 await p.locator('.vh-switch button').nth(2).tap();await tap('.vh-play');await p.waitForSelector('.vh-journal');
 await tap('.vh-reset');await p.waitForSelector('.vh-play');await tap('.vh-links a');
 await p.waitForSelector('#paper');await tap('#discover');await p.waitForSelector('#album');await p.waitForSelector('dialog pre');await tap('#close');await tap('#album button');await p.waitForSelector('dialog img');await tap('#close');
 await tap('.vv-btn-lock');await p.waitForSelector('#start');await tap('#trip');await tap('#exitTrip');await p.waitForSelector('#chosen');
 assert.deepEqual(issues,[]);console.log(channel,'mobile emulation tap, slider, switch, reveal, replay, PDF deep link, gallery, lock, practice PASS');
 }finally{await b.close()}
}})().catch(e=>{console.error(e.message.slice(0,300));process.exitCode=1});
