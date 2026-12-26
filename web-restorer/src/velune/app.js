(()=>{
'use strict';
const $=id=>document.getElementById(id);
const data=JSON.parse($('assets').textContent);
$('assets').remove();
const source=$('worker').textContent;
const bytes=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const wasm=bytes(data.wasm);
const q=new URLSearchParams(location.hash.slice(1));
let en=q.has('en')||(!q.has('zh')&&navigator.language.startsWith('en'));
const t=(zh,english)=>en?english:zh;
const fmt=n=>n<1024?n+' B':n<1048576?(n/1024).toFixed(1)+' KB':(n/1048576).toFixed(1)+' MB';
const texts={
  edition:['文件在你的设备上处理','Files stay on this device'],
  create:['加密文件','Encrypt'],open:['打开文件','Open'],folder:['选择文件夹','Choose folder'],
  trip:['试试旅行相册','Try the travel album'],legacy:['旧版文件','Legacy disguise'],
  remove:['重新选择','Start over'],confirmLabel:['确认密码','Confirm password'],
  warning:['请记好密码。想在忘记密码时打开文件，可以同时生成恢复密钥','Keep your password. A recovery key gives you another way to open these files.'],
  cancel:['取消并锁定','Cancel and lock'],zip:['下载 ZIP','Download ZIP'],done:['文件已加密','Files encrypted'],
  finish:['完成并锁定','Finish and lock'],keyNote:['请单独记下恢复密钥。它也能打开文件，离开后就看不到了','Keep this key separately. It can open the file and disappears when you leave.'],
  keyJump:['记下恢复密钥 ↓','Save your recovery key ↓'],copyKey:['复制恢复密钥','Copy recovery key'],archive:['保存标准加密文件','Save standard encrypted file'],
  backupHint:['保存为 .velune 文件，不加封面。保存后再打开核对一次','Save a .velune file without a cover. Reopen it to check your files.'],
  appearanceLabel:['伪装外观','Choose a disguise'],
  custom:['选择自己的封面','Choose a custom cover'],wrap:['生成伪装文件','Create covered copy'],wrapped:['保存伪装文件','Save covered copy'],
  send:['用网盘或聊天软件传文件时，务必选择原件传输','Always send the original through cloud storage and messaging apps'],
  tourTitle:['灯塔以西','West of the lighthouse'],tourHint:['选一个外观，打开同一趟旅行','Three covers, one trip. Choose one to open.'],
  discover:['打开旅行相册','Open the album'],getTrip:['保存示例','Save sample'],exitTrip:['用示例练习加密','Practice encrypting'],practice:['用示例练习加密','Practice encrypting'],
  oldTitle:['旧版文件','Legacy disguise'],oldNote:['旧版文件没有加密，任何人都能还原。请先确认文件来源','Anyone can restore a legacy file without a password. Only open files you trust.'],
  oldChoose:['选择旧版文件','Choose a legacy file'],oldWarning:['每次还原一层，只保存你信任的文件','Restore one layer at a time. Only save files you trust.'],
  oldRestore:['还原文件','Restore file'],unmasked:['保存还原的文件','Save restored file'],
  oldReader:['保存旧版离线工具','Save standalone V1 restorer'],oldCreate:['给文件换上 JPG 外观','Use a JPEG cover'],oldSource:['原文件','Original file'],oldMask:['JPG 封面','JPEG cover'],
  disguise:['生成副本','Create copy'],masked:['保存副本','Save copy'],oldBack:['返回','Back'],
  foot:['文件在本机处理 · 切到后台前请先保存，离开后自动锁定','Processed on this device · Save before switching away. The page will lock.']
};
const extensions=['jpg','png','gif','mp4','mov','mkv','pdf'];
let active='start',opening=false,items=[],worker=null,viewer=null,entries=[],archive=null,kind=1,cover=null,token=0,previewURL='',pending=false,travel=false;
const links=new Map();
function label(){
  document.documentElement.lang=en?'en':'zh-CN';
  for(const [id,pair] of Object.entries(texts))$(id).textContent=pair[+en];
  $('lang').textContent=t('EN','中文');
  $('close').ariaLabel=t('关闭','Close');
  $('art').src='data:image/webp;base64,'+data.icon;
  $('sunset').src='data:image/webp;base64,'+data.dusk;
  $('paper').src='data:image/png;base64,'+data.posters[3];
  $('sunset').alt=t('海边日落','Coastal sunset');
}
function say(s='',bad=false){$('status').textContent=s;$('status').classList.toggle('error',bad)}
function release(id){
  if(links.has(id))URL.revokeObjectURL(links.get(id));
  links.delete(id);$(id).removeAttribute('href');$(id).hidden=true;
}
function offer(id,blob,name){
  release(id);const url=URL.createObjectURL(blob);links.set(id,url);
  if(name)$(id).download=name;
  $(id).href=url;$(id).hidden=false;
}
function busy(flag){
  pending=flag;$('cancel').textContent=active==='result'?t('取消生成','Cancel cover'):t(...texts.cancel);
  $('cancel').hidden=!flag;
  $('start').inert=flag;
  $('options').inert=flag;$('old').inert=flag;
  $('journey').inert=flag;
  $('appearance').inert=flag;
  viewer?.busy(flag);
}
function show(page){
  active=page;
  for(const id of ['start','space','result','journey','old'])$(id).hidden=id!==page;
  window.scrollTo(0,0);
}
function clearMedia(){
  $('preview').close();$('media').replaceChildren();$('caption').textContent='';
  if(previewURL)URL.revokeObjectURL(previewURL);previewURL='';
}
function endWorker(){worker?.terminate();worker=null}
let demoIndex=q.has('film')?1:q.has('paper')?2:0;
let filmURL='';
function clearFilm(){
  if(filmURL){
    $('movie').pause();$('movie').removeAttribute('src');$('movie').load();
    URL.revokeObjectURL(filmURL);filmURL='';
  }
}
function reset(mode=false){
  clearFilm();$('practice').hidden=true;
  $('drop').classList.remove('over');$('oldName').textContent='';$('oldDetails').hidden=true;$('oldCreate').parentElement.open=false;
  token++;endWorker();clearMedia();
  viewer?.destroy();viewer=null;entries=[];items=[];archive=null;cover=null;kind=1;travel=false;
  for(const id of [...links.keys()])release(id);
  for(const id of ['browser','album','items','formats'])$(id).replaceChildren();
  for(const id of ['keyText','coverName','count'])$(id).textContent='';
  for(const el of document.querySelectorAll('input')){el.value='';el.checked=false}
  clearCover();$('keyJump').hidden=true;$('recovery').hidden=true;$('album').hidden=true;
  $('copyKey').textContent=t(...texts.copyKey);$('chosen').hidden=true;$('drop').hidden=false;
  busy(false);say();show('start');opening=mode;
  $('files').multiple=!mode;$('folder').hidden=mode;
  $('create').setAttribute('aria-pressed',!mode);$('open').setAttribute('aria-pressed',mode);
  $('heading').textContent=mode?t('打开加密文件','Open an encrypted file'):t('把文件拖到这里','Drop your files here');
  $('pick').textContent=mode?t('选择文件','Choose a copy'):t('选择文件','Choose files');
  $('hint').textContent=mode?t('选择 .velune、.apate 或伪装文件','Choose a .velune file, an older .apate file or a file with a cover'):t('照片、视频和文档都可以一起放进来','Keep photos, videos and documents together');
  $('confirm').required=!mode;
  $('confirm').hidden=$('confirmLabel').hidden=$('warning').hidden=mode;
  $('keyLabel').textContent=mode?t('使用恢复密钥','Use recovery key'):t('同时生成恢复密钥','Generate a recovery key');
  $('submit').textContent=mode?t('打开','Open'):t('加密并核对','Encrypt and verify');
  setPasswordLabel();
}
function setPasswordLabel(){
  $('passLabel').textContent=opening?($('key').checked?t('恢复密钥','Recovery key'):t('密码','Password')):t('设置密码','Set a password');
}
function lock(){
  reset(true);say(t('已锁定','Locked'));
}
function select(selection){
  if(pending)return;
  if(!selection.length || (opening && (selection.length!==1 || !selection[0].file))){
    say(t('请选择一个完整副本','Choose one complete copy'),true);return;
  }
  let total=0,paths=0;
  const names=new Set();
  for(const item of selection){
    total+=item.file?.size||0;paths+=new TextEncoder().encode(item.name).length;
    if(!opening && (total>128*1048576||selection.length>10000||paths>4194304)){
      say(t('加密副本最多 128 MiB，请分批选择','The encrypted copy must fit in 128 MiB. Choose fewer files.'),true);return;
    }
    if(names.has(item.name)){say(t('有文件重名，请分开添加或先改名','Duplicate paths. Rename the files or create separate copies.'),true);return}
    names.add(item.name);
  }
  items=selection;$('drop').hidden=true;$('chosen').hidden=false;
  $('count').textContent=opening?t('打开文件','Open copy'):items.length+t(' 项 · ',' items · ')+fmt(total);
  $('items').replaceChildren();
  for(const item of items.slice(0,8)){
    const li=document.createElement('li');li.dir='auto';li.textContent=item.name;$('items').append(li);
  }
  if(items.length>8){const li=document.createElement('li');li.textContent='… +'+(items.length-8);$('items').append(li)}
  say();$('secret').focus();
}
async function dropped(dt){
  const gen=token,all=[];
  const files=Array.from(dt.files);
  if(!files.length)return;
  let total=0,pathBytes=0;
  function add(name,file){
    total+=file?.size||0;
    pathBytes+=new TextEncoder().encode(name).length;
    if(all.length>=10000 || pathBytes>4194304 || (!opening && total>128*1048576))throw new RangeError();
    all.push({name,file});
  }
  async function visit(node,prefix,depth){
    if(gen!==token||depth>64||!node)throw Error();
    const name=prefix+node.name;
    if(node.kind==='file'||node.isFile){
      const file=node.kind==='file'?await node.getFile():await new Promise((ok,fail)=>node.file(ok,fail));
      add(name,file);return;
    }
    if((node.kind!=='directory'&&!node.isDirectory)||opening)throw Error();
    add(name,null);
    if(node.kind==='directory'){
      for await(const child of node.values())await visit(child,name+'/',depth+1);
    }else{
      const r=node.createReader();
      while(true){
        const batch=await new Promise((ok,fail)=>r.readEntries(ok,fail));
        if(!batch.length)break;
        for(const child of batch)await visit(child,name+'/',depth+1);
      }
    }
  }
  try{
    const input=Array.from(dt.items||[]).filter(i=>i.kind==='file');
    if(input.length && input.length!==files.length)throw Error();
    // Capture every handle in the drop event, before the drag data store closes.
    // file:// Chromium may expose directory entries whose readEntries fails.
    const handles=input.length&&input.every(i=>typeof i.getAsFileSystemHandle==='function')
      ?Promise.all(input.map(i=>i.getAsFileSystemHandle())):null;
    const legacy=handles?null:input.map(i=>i.webkitGetAsEntry?.());
    busy(true);
    const nodes=handles?await handles:legacy;
    if(nodes.length&&nodes.every(Boolean)){
      for(const node of nodes)await visit(node,'',0);
    }else if(!handles&&!input.some(i=>i.webkitGetAsEntry)){
      for(const file of files)add(file.name,file);
    }else throw Error();
    if(gen===token){busy(false);select(all)}
  }catch(error){
    if(gen!==token)return;
    busy(false);
    say(error instanceof RangeError?t('请分批加入文件','Add fewer files at a time'):t('请点击选择文件或文件夹','Choose files or a folder with the buttons'),true);
  }
}
function fail(code,op,requestKind){
  const wrapping=op==='wrap';
  endWorker();busy(false);
  if(active==='space')lock();
  const msg={
    1:t('请换一份加密文件，也可以回到首页打开旧版文件','Choose a supported copy or use the V1 restorer'),
    2:t('请换用完整的原件或标准加密文件','Try an intact original or a separate backup'),
    3:t('请核对密码或恢复密钥，再试一次','Check your password or recovery key and try again'),
    6:t('超出当前容量，请减少所选内容','The selection is too large. Choose fewer items.'),
    10:t('请换用电脑上的 Chrome 或 Edge','Try Chrome or Edge on a computer'),
    12:t('文件已经变化，请重新选择','The file changed. Select it again.'),
    13:t('没找到加密内容，请换用原件或标准加密文件','Choose an original file or a separate backup'),
    15:t('请检查重名文件和文件夹名称','Check for duplicate or unsupported names'),
    17:t('请检查密码、密钥或文件名','Check the password, recovery key or filenames')
  };
  if(op==='legacy'){say(code===6?t('每份最多还原 256 MiB','Restore up to 256 MiB at once'):t('请选择完整的旧版文件','Choose an intact legacy file'),true);return}
  if(wrapping&&cover&&kind===1&&requestKind===1&&(code===1||code===2)){
    $('still').textContent=t('只用静态画面做封面','Use the main photo only');
    $('still').hidden=false;
    say(t('如果是动态或 HDR 照片，可以只用主画面。原图会保留','For motion or HDR photos, try the main image alone. Your original stays intact.'));
    return;
  }
  say(wrapping?t('请换一个封面。仍可保存标准加密文件','Try a different cover. You can still save the standard encrypted file.'):(msg[code]||t('没有完成，请重新选择本机文件','Try again with files on this device')),true);
}
function begin(m){
  const gen=token;
  try{
    const w=new Worker('data:text/javascript;charset=utf-8,'+encodeURIComponent(source));worker=w;
    w.onerror=()=>{if(gen===token&&worker===w)fail(7,m.op)};
    w.onmessage=({data:d})=>{
      if(gen!==token||worker!==w)return;
      if(d.op==='error'){fail(d.code,m.op,m.kind);return}
      if(d.op==='progress'){say(t('正在处理 · ','Processing · ')+Math.min(100,Math.floor(100*d.done/d.total))+'%');return}
      if(d.op==='derived'){endWorker();begin({op:'open',file:m.file,secret:d.secret,key:false});return}
      busy(false);say();
      if(d.op==='legacy'){
        endWorker();offer('unmasked',d.blob,'Restored.bin');
        say(t('文件已还原。保存后按原来的文件类型改名','Restored. Rename the saved file with its original extension.'));
        return;
      }
      if(d.op==='created'){
        endWorker();archive=d.archive;items=[];$('items').replaceChildren();$('count').textContent='';
        offer('archive',archive);show('result');
        const key=new Uint8Array(d.key);
        if(key.length){$('keyJump').hidden=false;$('recovery').hidden=false;$('keyText').textContent=new TextDecoder().decode(key);key.fill(0)}
        chooseCover(1);return;
      }
      if(d.op==='wrapped'){
        endWorker();offer('wrapped',d.blob,'Velune.'+extensions[kind-1]);
        $('wrap').hidden=true;say(t('伪装文件已生成','Your file is ready to save'));$('wrapped').focus();return;
      }
      if(d.op==='entries'){
        entries=d.entries;items=[];$('items').replaceChildren();$('count').textContent='';show('space');
        viewer=createViewer($('browser'),entries,{en,lock,preview:openPreview,verify:()=>send('verify'),save:ids=>send('export',{ids})});
        if(travel){
          clearFilm();album();$('practice').hidden=false;
          if(q.has('focus')){
            const name=['Moonrise.webp','Twilight.mp4','Journal.txt'][demoIndex];
            const file=entries.find(e=>e.name.split('/').pop()===name);
            if(file)openPreview(file);
          }
        }
        return;
      }
      if(d.op==='verified')say(t('全部内容已核对','All files verified'));
      if(d.op==='zip'){offer('zip',d.blob);say(t('请保存到不自动同步的文件夹，ZIP 未加密','Save the unencrypted ZIP outside synced folders'));$('zip').focus()}
      if(d.op==='preview')display(d.blob,entries.find(e=>e.id===d.id),gen);
    };
    w.postMessage({...m,wasm},m.secret?[m.secret]:[]);
  }catch{if(m.secret?.byteLength)new Uint8Array(m.secret).fill(0);fail(7,m.op)}
}
function send(op,extra={}){
  if(pending||!worker)return;
  release('zip');
  if(op==='export'){
    const ids=new Set(extra.ids);
    const size=entries.filter(e=>ids.has(e.id)).reduce((n,e)=>n+e.bytes+BigInt(76+2*e.zipNameLength),22n);
    if(size>134217728n||!ids.size){say(t('请分批导出，每份 ZIP 最多 128 MiB','Export fewer files, up to 128 MiB per ZIP'),true);return}
  }
  busy(true);say(t('正在核对','Checking files'));worker.postMessage({op,...extra});
}
function openFile(file,secret,key=false){
  busy(true);say(t('正在打开','Opening'));begin({op:key?'open':'derive',file,secret,key});
}
$('credentials').onsubmit=e=>{
  e.preventDefault();
  if(pending||!items.length)return;
  const pass=$('secret').value;
  if(!opening&&pass!==$('confirm').value){say(t('两次密码不同，请重新确认','Passwords differ. Check the second one.'),true);return}
  const secret=new TextEncoder().encode(pass);
  if(!secret.length||secret.length>4096||(!opening&&Array.from(pass).length<8)){
    const long=secret.length>4096;
    secret.fill(0);say(long?t('内容太长，请检查密码或恢复密钥','Check the length of your password or recovery key'):t('密码至少需要 8 个字符','Use at least 8 characters'),true);return;
  }
  $('secret').value=$('confirm').value='';
  if(opening)openFile(items[0].file,secret.buffer,$('key').checked);
  else {busy(true);say(t('正在加密并核对','Encrypting and verifying'));begin({op:'create',items,secret:secret.buffer,recovery:$('key').checked})}
};
let coverURL='';
function clearCover(){
  $('coverPreview').replaceChildren();
  if(coverURL)URL.revokeObjectURL(coverURL);
  coverURL='';
}
function renderCover(){
  clearCover();
  const box=$('coverPreview');
  const ext=extensions[kind-1],video=kind>3&&kind<7;
  const title=ext.toUpperCase();
  $('publicNote').textContent=t('所有人都能看到封面，请避开私人内容','Anyone can see the cover. Leave out personal details.');
  if(kind>=6)$('publicNote').textContent+=t('。加密附件可单独取出，打开仍需密码或恢复密钥',' The encrypted attachment can be saved separately. Opening it still requires a password or recovery key.');
  if(kind===7)$('publicNote').textContent+=t('。PDF 请用内置模板或相同版式的文件',' Use the built-in PDF or a matching template.');
  const fallback=()=>{box.textContent=title+' · '+t('请在原应用中预览','Preview in the original app')};
  box.classList.toggle('customCover',!!cover);
  if(cover&&kind===7){fallback();return}
  const el=document.createElement(video?'video':'img');
  const type=['image/jpeg','image/png','image/gif','video/mp4','video/quicktime','video/x-matroska','application/pdf'][kind-1];
  const alt=t('封面预览','Cover preview')+' · '+title;
  if(video){
    el.playsInline=true;el.muted=true;el.loop=true;el.controls=true;el.preload='metadata';el.ariaLabel=alt;
    if(!cover)el.poster='data:image/jpeg;base64,'+data.posters[kind-4];
  }else el.alt=alt;
  el.onerror=()=>{
    if(!el.isConnected)return;
    if(video&&!cover){const still=document.createElement('img');still.alt=alt;still.src=el.poster;box.replaceChildren(still)}
    else fallback();
  };
  box.replaceChildren(el);
  if(kind===7)el.src='data:image/png;base64,'+data.posters[3];
  else {
    const file=cover?cover.slice(0,cover.size,type):new Blob([bytes(data.covers[kind-1])],{type});
    coverURL=URL.createObjectURL(file);el.src=coverURL;
  }
}
let coverTurn=0;
function chooseCover(id,custom=null){
  coverTurn++;$('wrap').disabled=false;$('still').hidden=true;
  release('wrapped');$('wrap').hidden=false;say();kind=id;cover=custom;renderCover();
  $('formats').replaceChildren();
  extensions.forEach((ext,i)=>{
    const b=document.createElement('button');b.textContent=ext.toUpperCase();
    b.setAttribute('aria-pressed',i+1===kind&&!custom);b.onclick=()=>{chooseCover(i+1);$('formats').children[i].focus({preventScroll:true})};
    $('formats').append(b);
  });
  $('coverName').textContent=cover?cover.name:t('内置封面 · ','Built-in cover · ')+extensions[kind-1].toUpperCase();
  if(!custom)$('cover').value='';
  $('custom').textContent=cover?t('更换自己的封面','Change cover'):t(...texts.custom);
  $('wrap').textContent=t('生成伪装文件','Create covered file')+' · '+extensions[kind-1].toUpperCase();
  $('wrapped').textContent=t('保存伪装文件','Save covered file')+' · '+extensions[kind-1].toUpperCase();
}
async function coverKind(file){
  const b=new Uint8Array(await file.slice(0,24).arrayBuffer());
  const sig=String.fromCharCode(...b);
  if(b[0]===255&&b[1]===216&&b[2]===255)return 1;
  if(sig.startsWith('\x89PNG\r\n\x1a\n'))return 2;
  if(/^GIF8[79]a/.test(sig))return 3;
  if(sig.slice(4,8)==='ftyp'){
    const brand=new DataView(b.buffer).getUint32(0)===1?16:8;
    return sig.slice(brand,brand+4)==='qt  '?5:4;
  }
  if(sig.startsWith('\x1aE\xdf\xa3'))return 6;
  if(sig.startsWith('%PDF-'))return 7;
  return 0;
}
$('cover').onchange=async e=>{
  const f=e.target.files[0];e.target.value='';
  if(!f||active!=='result'||!archive||pending)return;
  const gen=token,turn=++coverTurn;
  release('wrapped');$('still').hidden=true;$('wrap').hidden=false;$('wrap').disabled=true;
  let id=0;
  try{id=await coverKind(f)}catch{}
  if(gen!==token||turn!==coverTurn||active!=='result')return;
  const max=id===4||id===5?128:32;
  if(!id||f.size>max*1024*1024){
    chooseCover(kind);
    $('wrap').disabled=true;
    say(!id?t('请换一个封面，试试 JPG、PNG 或 MP4','Try a different cover, like a JPG, PNG or MP4'):
      t('这份封面太大，请选择 '+max+' MiB 以内的文件','Choose a cover up to '+max+' MiB'),true);
    return;
  }
  chooseCover(id,f);
};
$('custom').onclick=()=>$('cover').click();
$('wrap').onclick=()=>wrapCover(kind);
$('still').onclick=()=>{if(kind===1&&cover&&!$('still').hidden)wrapCover(8)};
function wrapCover(requestKind){
  if(!archive||pending||$('wrap').disabled)return;
  $('still').hidden=true;
  release('wrapped');busy(true);say(t('正在生成并核对','Creating and checking'));
  begin({op:'wrap',archive,kind:requestKind,cover:cover||new Blob([bytes(data.covers[kind-1])])});
};
$('keyJump').onclick=()=>{$('recovery').scrollIntoView({block:'center'});$('copyKey').focus({preventScroll:true})};
$('copyKey').onclick=async()=>{
  const generation=token;
  try{
    await navigator.clipboard.writeText($('keyText').textContent);
    if(generation===token)say(t('已复制，请单独保管','Copied. Keep it separate.'));
  }catch{
    if(generation!==token)return;
    window.getSelection().selectAllChildren($('keyText'));
    say(t('已选中，请手动复制','Selected. Copy the key manually.'));
  }
};
const types={jpg:'image/jpeg',jpeg:'image/jpeg',gif:'image/gif',png:'image/png',webp:'image/webp',avif:'image/avif',bmp:'image/bmp',ico:'image/x-icon',mp4:'video/mp4',webm:'video/webm',mov:'video/quicktime',m4v:'video/mp4',mkv:'video/x-matroska',avi:'video/x-msvideo',mp3:'audio/mpeg',aac:'audio/aac',wav:'audio/wav',m4a:'audio/mp4',ogg:'audio/ogg',oga:'audio/ogg',flac:'audio/flac',opus:'audio/ogg',mid:'audio/midi',midi:'audio/midi',txt:'text/plain',md:'text/plain',text:'text/plain',markdown:'text/plain',log:'text/plain'};
const mime=e=>Object.hasOwn(types,e.dest.split('.').pop().toLowerCase())?types[e.dest.split('.').pop().toLowerCase()]:'';
function openPreview(e){
  if(!mime(e)||e.bytes>33554432n||(mime(e)==='text/plain'&&e.bytes>1048576n)){
    say(t('请先导出，再打开查看','Export this file to view it'),true);return;
  }
  send('preview',{id:e.id});
}
async function display(blob,e,gen){
  clearMedia();
  const type=mime(e);
  if(!type)return;
  let element;
  if(type==='text/plain'){
    const text=await blob.text();
    if(gen!==token||active!=='space')return;
    element=document.createElement('pre');element.textContent=text;
  }else{
    const image=type.startsWith('image/');
    element=document.createElement(image?'img':type.split('/')[0]);
    element.onerror=()=>{if(gen===token&&element.isConnected)$('media').textContent=t('请导出后换个应用打开','Export and open in another app')};
    if(!image){element.controls=true;element.playsInline=true;element.preload='metadata'}
    previewURL=URL.createObjectURL(blob.slice(0,blob.size,type));element.src=previewURL;
  }
  $('media').replaceChildren(element);$('caption').textContent=e.name;$('preview').showModal();
}
function album(){
  const section=$('album');section.hidden=false;
  const titles={'Moonrise.webp':t('月升','Moonrise'),'Sunset.webp':t('日落','Sunset'),'Twilight.mp4':t('暮色 · 影片','Twilight · Film'),'Journal.txt':t('旅行日记','Journal'),'Stars.gif':t('星空','Stars')};
  for(const [name,title] of Object.entries(titles)){
    const e=entries.find(x=>x.name.split('/').pop()===name);if(!e)continue;
    const b=document.createElement('button');b.textContent=title;
    b.style.setProperty('--sky','url(data:image/webp;base64,'+(name==='Sunset.webp'||name==='Twilight.mp4'?data.dusk:data.night)+')');
    if(name==='Stars.gif')b.style.setProperty('--sky','url(data:image/gif;base64,'+data.stars+')');
    b.onclick=()=>openPreview(e);section.append(b);
  }
}
const sampleTypes=['image/jpeg','video/mp4','application/pdf'];
const sampleNames=['Sunset.jpg','Moonrise.mp4','Moonrise.pdf'];
function chooseSample(i){
  clearFilm();demoIndex=i;say();
  $('sampleName').textContent=sampleNames[i];
  $('sunset').hidden=i!==0;$('movie').hidden=i!==1;$('paper').hidden=i!==2;
  if(i===1){
    filmURL=URL.createObjectURL(sample());$('movie').src=filmURL;
    if(!matchMedia('(prefers-reduced-motion: reduce)').matches)$('movie').play().catch(()=>{});
  }
  [...$('choices').children].forEach((b,j)=>b.setAttribute('aria-pressed',i===j));
}
function tour(){
  reset();show('journey');travel=true;
  $('choices').replaceChildren();
  [t('照片','Photo'),t('影片','Film'),'PDF'].forEach((text,i)=>{
    const b=document.createElement('button');b.textContent=text;b.onclick=()=>chooseSample(i);
    $('choices').append(b);
  });
  chooseSample(demoIndex);
}
function sample(){return new File([bytes(data.trip[demoIndex])],sampleNames[demoIndex],{type:sampleTypes[demoIndex]})}
$('getTrip').onclick=()=>{
  const a=document.createElement('a');const url=URL.createObjectURL(sample());
  a.download=sampleNames[demoIndex];a.href=url;a.click();setTimeout(()=>URL.revokeObjectURL(url),30000);
  say(t('示例密码是 Velune Sunset','Sample password is Velune Sunset'));
};
function discover(){
  if(pending||!travel)return;
  openFile(sample(),new TextEncoder().encode('Velune Sunset').buffer);
}
$('discover').onclick=discover;
$('scene').ondragstart=e=>e.dataTransfer.setData('application/x-velune-trip','sunset');
$('discover').ondrop=e=>{e.preventDefault();if(e.dataTransfer.getData('application/x-velune-trip')==='sunset')discover()};
$('trip').onclick=tour;
$('exitTrip').onclick=$('practice').onclick=()=>{
  reset();
  select([['Photos/Sunset.webp',data.dusk],['Photos/Moonrise.webp',data.night],['Journal.txt',data.journal],['Stars.gif',data.stars]].map(([name,value])=>({name,file:new File([bytes(value)],name.split('/').pop())})));
};
$('browser').addEventListener('input',()=>{if(links.has('zip')){release('zip');say()}},true);
$('browser').addEventListener('click',e=>{if(links.has('zip')&&e.target.closest('button')){release('zip');say()}},true);
$('close').onclick=clearMedia;
$('preview').oncancel=clearMedia;
$('preview').onclick=e=>{if(e.target===$('preview'))clearMedia()};
$('lang').onclick=()=>{en=!en;label();if(active==='journey')tour();else reset(opening)};
$('brand').onclick=$('create').onclick=()=>reset();
$('open').onclick=()=>reset(true);
$('key').onchange=()=>{if(opening){$('secret').value='';setPasswordLabel();$('secret').focus()}};
$('pick').onclick=()=>$('files').click();
$('folder').onclick=()=>$('dirs').click();
for(const id of ['files','dirs'])$(id).onchange=e=>{
  if(active!=='start'||pending||!e.target.files.length){e.target.value='';return}
  select(Array.from(e.target.files,f=>({file:f,name:f.webkitRelativePath||f.name})));
  e.target.value='';
};
window.ondragover=e=>{e.preventDefault();if(active==='start'&&!pending&&$('chosen').hidden)$('drop').classList.add('over')};
window.ondragleave=e=>{if(!e.relatedTarget)$('drop').classList.remove('over')};
window.ondrop=e=>{
  e.preventDefault();$('drop').classList.remove('over');
  if(active==='start'&&!pending&&$('chosen').hidden)dropped(e.dataTransfer);
};
$('finish').onclick=lock;$('remove').onclick=()=>reset(opening);
$('cancel').onclick=()=>{
  if(active==='result'&&archive){token++;endWorker();busy(false);say(t('已取消，仍可保存标准加密文件','Cancelled. You can still save the standard encrypted file.'));return}
  const creating=active==='start'&&!opening;reset(!creating);say(t('已取消','Cancelled'));
};
$('legacy').onclick=()=>{reset();show('old')};
$('oldBack').onclick=()=>reset();
$('oldChoose').onclick=()=>$('oldInput').click();
$('oldInput').onchange=e=>{
  release('unmasked');say();
  const f=e.target.files[0];$('oldDetails').hidden=!f;
  $('oldName').textContent=f?.name||'';
};
$('oldRestore').onclick=()=>{
  const file=$('oldInput').files[0];
  if(!file||pending)return;
  release('unmasked');busy(true);say(t('正在还原','Restoring'));begin({op:'legacy',file});
};
$('oldReader').onclick=()=>{
  reset();
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([bytes(data.legacy)],{type:'text/html'}));
  a.download='apate-v1-restorer-offline-1.0.0-rc.1.html';a.click();
  const url=a.href;setTimeout(()=>URL.revokeObjectURL(url),30000);
  say(t('用浏览器打开刚保存的旧版工具','Open the downloaded V1 restorer in your browser'));
};
$('source').onchange=$('mask').onchange=()=>{token++;release('masked');say()};
$('disguise').onclick=async()=>{
  const gen=++token;release('masked');
  const f=$('source').files[0],mask=$('mask').files[0];
  if(!f||!mask||mask.size>16777216||f.size>134217728){say(t('请选一个文件和一张 JPG，分别最多 128 MiB 和 16 MiB','Choose a file up to 128 MiB and a JPEG up to 16 MiB'),true);return}
  try{
    const sig=new Uint8Array(await mask.slice(0,3).arrayBuffer());
    if(sig[0]!==255||sig[1]!==216||sig[2]!==255)throw Error();
    const h=Math.min(mask.size,f.size),tail=new DataView(new ArrayBuffer(4));
    tail.setInt32(0,mask.size,true);
    const head=new Uint8Array(await f.slice(0,h).arrayBuffer());
    if(gen!==token)return;
    offer('masked',new Blob([mask,f.slice(h),head.reverse(),tail],{type:'image/jpeg'}),f.name+'.jpg');
    say(t('这是未加密的副本。传输时请选择原件','Unencrypted copy. Send the original file.'));
  }catch{if(gen===token)say(t('请换一张 JPG 再试','Try another JPEG'),true)}
};
addEventListener('pagehide',lock);
document.addEventListener('visibilitychange',()=>{if(document.hidden&&(pending||active!=='start'||items.length))lock()});
label();reset(q.has('open'));if(q.has('trip'))tour();
})();
