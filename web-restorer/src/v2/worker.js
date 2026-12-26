// Each selected archive has a new reader worker. The memory-hard step runs
// in a separate ephemeral worker. Only byte buffers cross the worker boundary.
'use strict';
let api, file, local;
const reader = typeof FileReaderSync === 'function' ? new FileReaderSync() : null;
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const encoder = new TextEncoder();
const LIMIT = 128 * 1024 * 1024;
function check(code) { if (code) throw code; }
function u64(value) {
  if (typeof value !== 'bigint') throw 17;
  if (value < 0n || value > 0xffffffffffffffffn) throw 4;
  return value;
}
function fileRead(offset, addr, len) {
  try {
    if (offset < 0n || offset + BigInt(len) > BigInt(file.size)) return 7;
    const start = Number(offset);
    const bytes = local ? local.subarray(start, start + len) : new Uint8Array(reader.readAsArrayBuffer(file.slice(start, start + len)));
    if (bytes.length !== len) return 7;
    new Uint8Array(api.memory.buffer, addr >>> 0, len).set(bytes);
    return 0;
  } catch { return 7; }
}
function result() {
  const data = new Uint8Array(api.memory.buffer, api.output() >>> 0, api.size()).slice();
  api.forget_output();
  return data;
}
function parseEntries(data) {
  const view = new DataView(data.buffer, data.byteOffset, data.length);
  let at = 0;
  const entries = [], paths = new Set();
  function path() {
    const len = view.getUint32(at, true);
    at += 4;
    if (len > data.length - at) throw 2;
    const str = utf8.decode(data.subarray(at, at + len));
    at += len;
    return str;
  }
  while (at < data.length) {
    const id = view.getBigUint64(at, true), bytes = view.getBigUint64(at + 8, true);
    const dir = !!data[at + 16], bidi = !!data[at + 17];
    at += 18;
    const name = path(), dest = path();
    if (dest.split('/').some(x => !x || x === '..' || x === '.' || /[\\:\0]/.test(x))) throw 15;
    if (paths.has(dest)) throw 15;
    paths.add(dest);
    const zipNameLength=encoder.encode(dest).length + (dir ? 1 : 0);
    entries.push({ id, bytes, dir, bidi, name, dest, zipNameLength });
  }
  return entries;
}
const table = Uint32Array.from({ length: 256 }, (_, n) => {
  for (let i=0; i<8; i++) n=(n>>>1) ^ ((n&1) ? 0xedb88320 : 0);
  return n >>> 0;
});
function record(length, words, shorts) {
  const b = new Uint8Array(length), d = new DataView(b.buffer);
  for (const [at, value] of words) d.setUint32(at,value,true);
  for (const [at, value] of shorts) d.setUint16(at,value,true);
  return b;
}
// ZIP STORE with UTF-8 paths. Both central and local headers count against the cap.
// The caller receives only the completed Blob after authentication and all reads.
function pack(entries) {
  const parts=[], directory=[], names=new Set();
  let size=0, indexSize=0;
  const list=entries.map(e=>{
    if (names.has(e.dest)) throw 15;
    names.add(e.dest);
    const name=encoder.encode(e.dest+(e.dir?'/':''));
    if(name.length>65535) throw 6;
    size+=30+name.length+Number(e.bytes);
    indexSize+=46+name.length;
    if(size+indexSize+22>LIMIT) throw 6;
    return {...e, name};
  });
  if (!list.length || list.length>65535) throw 6;
  let pos=0;
  for (const e of list) {
    const pieces=[];
    let crc=0xffffffff;
    for(let off=0n;off<e.bytes;){
      const n=Number(e.bytes-off>1048576n?1048576n:e.bytes-off);
      check(api.read_part(u64(e.id),u64(off),n));
      const data=result();
      if(data.byteLength!==n) throw 7;
      for(const b of data) crc=(crc>>>8)^table[(crc^b)&255];
      pieces.push(data);
      off+=BigInt(n);
    }
    crc=(crc^0xffffffff)>>>0;
    const n=Number(e.bytes), l=e.name.length;
    parts.push(record(30,[[0,0x04034b50],[14,crc],[18,n],[22,n]],[[4,20],[6,2048],[12,33],[26,l]]),e.name,...pieces);
    directory.push(record(46,[[0,0x02014b50],[16,crc],[20,n],[24,n],[38,e.dir?16:0],[42,pos]],[[4,20],[6,20],[8,2048],[14,33],[28,l]]),e.name);
    pos+=30+l+n;
  }
  const end=record(22,[[0,0x06054b50],[12,indexSize],[16,pos]],[[8,list.length],[10,list.length]]);
  return new Blob([...parts,...directory,end],{type:'application/zip'});
}
let entries;
self.onmessage=async ({data:m})=>{
  try {
    if (m.op==='export') {
      if (!entries) throw 16;
      const selected=new Set(m.ids.map(u64));
      const set=entries.filter(e=>selected.has(e.id));
      if(set.length!==selected.size) throw 4;
      if(set.reduce((n,e)=>n+e.bytes,0n)>BigInt(LIMIT)) throw 6;
      check(api.verify());
      postMessage({op:'zip',blob:pack(set)});
      return;
    }
    if (m.op==='verify') {
      check(api.verify());
      postMessage({op:'verified'}); return;
    }
    if (api) throw 17;
    file=m.file;local=m.bytes?new Uint8Array(m.bytes):null;
    if (!Number.isSafeInteger(file.size)) throw 4;
    if (!local) {
      // Probe before KDF. Some file-origin engines cannot read a sliced File
      // in an isolated worker. Never retry those inputs as an unbounded Blob.
      try {
        if (!reader || reader.readAsArrayBuffer(file.slice(0,1)).byteLength!==1) throw 10;
      } catch { throw 10; }
    }
    const {instance}=await WebAssembly.instantiate(m.wasm,{host:{file_read:fileRead}});
    api=instance.exports;
    const a=new Uint8Array(m.secret);
    try {
      const ptr=api.input(a.length);
      if(!ptr) throw 17;
      new Uint8Array(api.memory.buffer,ptr>>>0,a.length).set(a);
    } finally {a.fill(0)}
    if(m.op==='derive'){
      check(api.derive(u64(BigInt(file.size))));
      const key=result();
      postMessage({op:'derived',secret:key.buffer},[key.buffer]);return;
    }
    if(m.op!=='open') throw 17;
    check(api.open_archive(u64(BigInt(file.size)),m.key?1:0));
    const raw=result();entries=parseEntries(raw);raw.fill(0);
    postMessage({op:'entries',entries});
  } catch(e) {
    if(m.secret?.byteLength) new Uint8Array(m.secret).fill(0);
    postMessage({op:'error',code:Number.isInteger(e)?e:7});
  }
};
