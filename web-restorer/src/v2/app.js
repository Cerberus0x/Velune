'use strict';
const $=id=>document.getElementById(id);
const english=navigator.language.toLowerCase().startsWith('en');
const tr=(zh,en)=>english?en:zh;
for(const e of document.querySelectorAll('[data-en]')) if(english)e.textContent=e.dataset.en;
document.documentElement.lang=tr('zh-CN','en');
const decode=text=>Uint8Array.from(atob(text), c=>c.charCodeAt(0));
const wasm=decode($('wasm').textContent);
const source=$('worker').textContent;
const fmt=value=>new Intl.NumberFormat(document.documentElement.lang).format(value);
let generation=0, file, worker, localBytes, entries=[], selected=new Set(), link, currentPage=0;
const limit=128n*1024n*1024n;
const errors={
  1:tr('不支持此格式。旧版文件请用 Legacy V1。','Unsupported format. Use Legacy V1 for old files.'),
  2:tr('副本不完整或已损坏。请保留原件。','Incomplete or damaged copy. Keep the original.'),
  3:tr('无法解锁。请检查凭据和副本。','Could not unlock. Check the credential and copy.'),
  6:tr('超出浏览器安全上限，请用离线 CLI 取回。','Browser limit exceeded. Use the offline CLI.'),
  7:tr('本地读取失败，请重新选择完整副本。','Local read failed. Select a complete copy again.'),
  10:tr('浏览器无法分段读取此副本。请改用桌面 Chrome 或离线 CLI，无需上传。','This browser cannot read this copy in chunks. Use desktop Chrome or the offline CLI. No upload is required.'),
  15:tr('路径不适合安全导出。','Unsafe export path.'),
  17:tr('请检查口令或恢复密钥格式。','Check the credential format.')
};
function status(s,err=false){$('status').textContent=s;$('status').classList.toggle('error',err)}
function release(){
  if(link)URL.revokeObjectURL(link);
  link=null;$('download').removeAttribute('href');$('download').hidden=true;
}
function stop(){
  generation++;
  worker?.terminate();worker=null;localBytes=null;
  release();
  $('secret').value='';$('query').value='';$('list').replaceChildren();
  selected.clear();entries=[];currentPage=0;
  $('count').textContent='';$('page').textContent='';
  $('tooBig').hidden=true;
  $('space').hidden=true;$('locked').hidden=false;
  busy(false);
}
function lock(clear=false){
  stop();
  if(clear){file=null;$('pick').value='';$('name').textContent=tr('选择 .apate 副本','Choose an .apate copy')}
  status(tr('已锁定。','Locked.'));
}
function busy(flag) {
  for(const id of ['open','key','secret','verify','save','select','query','next','prev']) $(id).disabled=flag;
  $('cancel').hidden=!flag;
  $('list').inert=flag;
  if(!flag && entries.length) refresh();
}
function choose(f){
  stop();file=f;
  $('name').textContent=f?f.name:tr('选择 .apate 副本','Choose an .apate copy');
  status(f?tr('仅在本机解锁。','Ready to unlock locally.'):'');
}
$('pick').onchange=e=>choose(e.target.files[0]);
window.ondragover=e=>e.preventDefault();
window.ondrop=e=>{e.preventDefault();$('pick').value='';choose(e.dataTransfer.files[0])};
$('cancel').onclick=()=>lock();
$('lock').onclick=()=>lock(true);
$('key').onchange=()=>{$('secret').value='';$('secret').focus()};
$('legacy').onclick=()=>{
  lock(true);
  const v1=new TextDecoder().decode(decode($('v1').textContent));
  document.open();document.write(v1);document.close();
};
addEventListener('pagehide',()=>lock(true));
document.addEventListener('visibilitychange',()=>{if(document.hidden)lock(true)});
function begin(m,gen) {
  if (gen!==generation){new Uint8Array(m.secret).fill(0);return}
  try{
    // The URL contains fixed application code only. A data worker also works
    // with opaque file origins that cannot load blob:null/... in WebKit.
    const w=new Worker('data:text/javascript;charset=utf-8,'+encodeURIComponent(source));worker=w;
    const fail=code=>{if(gen!==generation||w!==worker)return;stop();status(errors[code]||errors[7],true)};
    w.onerror=()=>fail(7);
    w.onmessage=({data:d})=>{
      if(gen!==generation||w!==worker)return;
      if(d.op==='error'){fail(d.code);return}
      if(d.op==='derived'){
        w.terminate();worker=null;
        begin({op:'open',secret:d.secret,key:false},gen);return;
      }
      if(d.op==='entries'){
        entries=d.entries;
        $('locked').hidden=true;$('space').hidden=false;
        render();
        status(tr('已验证目录。导出前会校验所有内容。','Directory authenticated. Contents are verified before export.'));
      }
      if(d.op==='verified')status(tr('副本内全部内容验证通过。','All contents verified.'));
      if(d.op==='zip'){
        release();
        try { link=URL.createObjectURL(d.blob) }
        catch { fail(7);return }
        $('download').href=link;$('download').hidden=false;
        status(tr('已生成未加密的 ZIP。下载后请重新打开核对。','Unencrypted ZIP ready. Reopen after download to check it.'));
      }
      busy(false);
    };
    const data=localBytes;
    // Transfer the last copy into the reader. Only small encrypted inputs use
    // this compatibility path for browsers without file-origin worker access.
    const transfer=[m.secret];
    if(m.op==='open' && data){transfer.push(data);localBytes=null}
    w.postMessage({...m,wasm,file:data?{size:file.size}:file,bytes:data},transfer);
  }catch{stop();status(errors[7],true)}
}
$('locked').onsubmit=e=>{
  e.preventDefault();
  if(worker || !$('cancel').hidden)return;
  if(!file || !$('secret').value) {status(tr('请选择副本并输入凭据。','Select a copy and enter a credential.'),true);return}
  const secret=new TextEncoder().encode($('secret').value);
  const key=$('key').checked;
  $('secret').value='';busy(true);
  status(tr('正在本机解锁…','Unlocking locally…'));
  const gen=generation;
  const start=()=>begin({op:key?'open':'derive',key,secret:secret.buffer},gen);
  if(file.size<=16*1024*1024){
    file.arrayBuffer().then(data=>{
      if(gen!==generation){secret.fill(0);return}
      localBytes=data;start();
    }).catch(()=>{secret.fill(0);if(gen===generation){stop();status(errors[7],true)}});
  }else start();
};
function refresh(){
  let bytes=0n;
  let zipBytes=22n;
  for(const e of entries) if(selected.has(e.id)) {
    bytes+=e.bytes;
    zipBytes+=e.bytes+76n+2n*BigInt(e.zipNameLength);
  }
  $('count').textContent=tr('已选 ','Selected ')+selected.size+' / '+entries.length+'  ·  '+fmt(bytes)+' B';
  $('save').disabled=!selected.size||zipBytes>limit;
  $('select').textContent=selected.size===entries.length?tr('取消全选','Clear all'):tr('全选','Select all');
  $('tooBig').hidden=zipBytes<=limit;
}
function render(){
  const q=$('query').value.toLowerCase();
  const rows=entries.filter(e=>e.name.toLowerCase().includes(q));
  const pageCount=Math.max(1,Math.ceil(rows.length/80));
  currentPage=Math.min(currentPage,pageCount-1);
  $('list').replaceChildren();
  for(const e of rows.slice(currentPage*80,currentPage*80+80)){
    const row=document.createElement('label'),box=document.createElement('input'),name=document.createElement('bdi'),n=document.createElement('small');
    box.type='checkbox';box.checked=selected.has(e.id);
    box.onchange=()=>{
      release();
      for(const it of entries) if(it.id===e.id||(e.dir&&it.name.startsWith(e.name+'/'))){
        if(box.checked)selected.add(it.id);else selected.delete(it.id);
      }
      if(e.dir)render();else refresh();
    };
    name.textContent=(e.bidi?'⚠ BiDi · ':'')+e.name+(e.name!==e.dest?' → '+e.dest:'');
    n.textContent=e.dir?tr('目录','Folder'):fmt(e.bytes)+' B';
    row.append(box,name,n);$('list').append(row);
  }
  $('pages').hidden=pageCount===1;$('page').textContent=(currentPage+1)+' / '+pageCount;
  refresh();
}
$('prev').onclick=()=>{currentPage=Math.max(0,currentPage-1);render()};
$('next').onclick=()=>{currentPage++;render()};
$('query').oninput=()=>{currentPage=0;render()};
$('select').onclick=()=>{release();selected=selected.size===entries.length?new Set():new Set(entries.map(e=>e.id));render()};
function send(op) {
  if(!worker || !$('cancel').hidden || (op==='export' && $('save').disabled))return;
  release();busy(true);status(tr('正在逐项验证…','Verifying every item…'));
  try{worker.postMessage({op,ids:[...selected]})}catch{stop();status(errors[7],true)}
}
$('verify').onclick=()=>send('verify');
$('save').onclick=()=>send('export');
