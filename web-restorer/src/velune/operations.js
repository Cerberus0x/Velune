// Shares the read-only reader's V1-independent parser and bounded ZIP encoder.
let slots=[], chunks=[[],[]], totals=[0,0], progressAt=0;
function partRead(slot,off,addr,len) {
  try {
    const src=slots[slot];
    if(!src || off<0n || off+BigInt(len)>BigInt(src.size))return 7;
    const start=Number(off);
    const buf=src.bytes instanceof Uint8Array ? src.bytes.subarray(start,start+len) :
      new Uint8Array(reader.readAsArrayBuffer(src.slice(start,start+len)));
    if(buf.length!==len)return 7;
    new Uint8Array(api.memory.buffer,addr>>>0,len).set(buf);
    return 0;
  } catch {return 7}
}
const host={
  file_read:fileRead,part_read:partRead,
  random_fill(addr,n){
    try {crypto.getRandomValues(new Uint8Array(api.memory.buffer,addr>>>0,n));return 0}
    catch {return 7}
  },
  append(id,addr,n){
    try{
      if(id>1 || slots[id] || totals[id]+n>(id?LIMIT+130*1024*1024:LIMIT))return 7;
      if(n) chunks[id].push(new Uint8Array(api.memory.buffer,addr>>>0,n).slice());
      totals[id]+=n;
      if(chunks[id].length>=1024)chunks[id]=[new Blob(chunks[id])];
      return 0;
    }catch{return 7}
  },
  seal(id,n){
    try{
      if(id>1 || slots[id] || BigInt(totals[id])!==n)return 7;
      slots[id]=new Blob(chunks[id]);chunks[id]=[];
      return BigInt(slots[id].size)===n?0:7;
    }catch{return 7}
  },
  discard(id){chunks[id]=[];slots[id]=null;totals[id]=0},
  report(done,total){
    if(total>0n && performance.now()-progressAt>150){
      progressAt=performance.now();postMessage({op:'progress',done:Number(done),total:Number(total)});
    }
  }
};
function input(a){
  try{
    const ptr=api.input(a.length);
    if(!ptr)throw 17;
    new Uint8Array(api.memory.buffer,ptr>>>0,a.length).set(a);
  }finally{a.fill(0)}
}
async function create(m){
  if(!reader || !crypto?.getRandomValues)throw 10;
  if(!m.items.length||m.items.length>10000)throw 6;
  let sum=0,names=0;
  for(const [i,item] of m.items.entries()){
    const bytes=item.file?.size??0;
    if(!Number.isSafeInteger(bytes) || bytes<0 || (sum+=bytes)>LIMIT)throw 6;
    const name=encoder.encode(item.name);
    if(!name.length||name.length>4096||(names+=name.length)>4194304)throw 6;
    slots[10+i]=item.file;
    input(name);check(api.add_item(i,BigInt(bytes),item.file?0:1));
  }
  input(new Uint8Array(m.secret));
  check(api.create_archive(m.recovery?1:0));
  const key=result();
  if(!slots[0]?.size || (m.recovery ? key.length!==74 : key.length!==0)) throw 7;
  postMessage({op:'created',archive:slots[0],key:key.buffer},[key.buffer]);
}
function preview(m){
  const e=entries?.find(x=>x.id===m.id&&!x.dir);
  if(!e || e.bytes>32n*1024n*1024n)throw 6;
  const pieces=[];
  for(let pos=0n;pos<e.bytes;){
    const n=Number(e.bytes-pos>1048576n?1048576n:e.bytes-pos);
    check(api.read_part(e.id,pos,n));
    const data=result();if(data.length!==n)throw 7;
    pieces.push(data);pos+=BigInt(n);
  }
  postMessage({op:'preview',id:e.id,blob:new Blob(pieces)});
}
self.onmessage=async({data:m})=>{
  try{
    if(m.op==='legacy'){
      const src=v1.createBlobSource(m.file);
      const info=await v1.inspectLegacyV1(src);
      if(!info.ok)throw 2;
      if(info.originalLength>256*1024*1024)throw 6;
      const pieces=[];
      const res=await v1.revealOneLayer(src,info,{write(chunk){pieces.push(chunk)}});
      const blob=new Blob(pieces,{type:'application/octet-stream'});
      if(blob.size!==info.originalLength||blob.size!==res.bytesWritten)throw 7;
      postMessage({op:'legacy',blob});return;
    }
    if(m.op==='export'){
      if(!entries)throw 16;
      const ids=new Set(m.ids.map(u64)),picked=entries.filter(e=>ids.has(e.id));
      if(!picked.length||picked.length!==ids.size)throw 4;
      check(api.verify());postMessage({op:'zip',blob:pack(picked)});return;
    }
    if(m.op==='preview'){preview(m);return}
    if(m.op==='verify'){check(api.verify());postMessage({op:'verified'});return}
    if(api)throw 17;
    api=(await WebAssembly.instantiate(m.wasm,{host})).instance.exports;
    if(m.op==='create'){await create(m);return}
    if(m.op==='wrap'){
      if(!reader)throw 10;
      slots[0]=m.archive;slots[2]=m.cover;
      check(api.wrap_archive(m.kind,BigInt(m.archive.size),BigInt(m.cover.size)));
      postMessage({op:'wrapped',blob:slots[1]});return;
    }
    file=m.file;
    if(!Number.isSafeInteger(file.size)||file.size<1)throw 2;
    if(file.size<=16*1024*1024)local=new Uint8Array(await file.arrayBuffer());
    if(!local){
      // Some file-origin workers expose the reader but cannot read File slices.
      try{
        if(!reader || reader.readAsArrayBuffer(file.slice(0,1)).byteLength!==1)throw 10;
      }catch{throw 10}
    }
    input(new Uint8Array(m.secret));
    if(m.op==='derive'){
      check(api.derive(BigInt(file.size)));
      const key=result();postMessage({op:'derived',secret:key.buffer},[key.buffer]);return;
    }
    if(m.op!=='open')throw 17;
    check(api.open_archive(BigInt(file.size),m.key?1:0));
    const raw=result();entries=parseEntries(raw);raw.fill(0);
    postMessage({op:'entries',entries});
  }catch(e){
    if(m.secret?.byteLength)new Uint8Array(m.secret).fill(0);
    postMessage({op:'error',code:Number.isInteger(e)?e:7});
  }
};
