"""Local LF lab. Independent PNG and MP4 framing, auth, browser recovery and failure probes."""
from pathlib import Path
import hashlib
import json
import os
import secrets
import shutil
import struct
import subprocess as sp
import sys
import tempfile
import zlib
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT/"core/target/release/apate-cli"
HTML = ROOT/"web-restorer/dist/2.0.0-lf-lab/apate-offline-2.0.0-lf-lab.html"
BROWSER = ROOT/"verification/local-recovery.cjs"

def check(ok,label):
    if not ok:
        raise RuntimeError(label)

def digest(path):
    with path.open("rb") as f:
        h=hashlib.sha256()
        while data:=f.read(1024*1024):
            h.update(data)
        return h.hexdigest()

def call(command,*args,key=None,mode="pw",fail=False):
    flags=[] if key is None else (["--recovery-key-env","LF_KEY"] if mode=="rk" else ["--passphrase-stdin"])
    env=dict(os.environ)
    if mode=="rk":
        env["LF_KEY"]=key
    r=sp.run([CLI,command,"--json",*flags,*args],capture_output=True,env=env,
             input=key.encode() if mode=="pw" and key else b"",timeout=120)
    check((r.returncode>0 if fail else r.returncode==0),(command,r.returncode,r.stderr[-180:]))
    if fail:
        check(not r.stdout and b'"ok":false' in r.stderr, "unsafe failure")
        return
    return json.loads(r.stdout)

def chunk(name,data):
    return struct.pack(">I",len(data))+name+data+struct.pack(">I",zlib.crc32(name+data))

def png(path):
    ihdr=struct.pack(">IIBBBBB",2,1,8,6,0,0,0)
    return path.write_bytes(b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",ihdr)+
        chunk(b"IDAT",zlib.compress(bytes([0,255,0,0,255,0,0,255,128])))+chunk(b"IEND",b""))

def video(path,fast):
    sp.run(["ffmpeg","-nostdin","-v","error","-f","lavfi","-i","testsrc2=s=160x96:r=12",
            "-f","lavfi","-i","sine=frequency=420","-t","1","-c:v","libx264","-g","4",
            "-c:a","aac",*(["-movflags","+faststart"] if fast else ["-map","0:v","-map","1:a","-map","1:a"]),path],check=True)

def independent_png(path,original,want):
    h=hashlib.sha256()
    count=0
    body=bytearray()
    with path.open('rb') as f:
        body.extend(f.read(8))
        while hdr:=f.read(8):
            n,tag=struct.unpack(">I4s",hdr)
            data=f.read(n)
            crc=f.read(4)
            check(zlib.crc32(tag+data)==int.from_bytes(crc,'big'),'png crc')
            if tag==b'apAt':
                check(int.from_bytes(data[:4],'big')==count,'ordinal')
                h.update(data[4:])
                count+=1
            else:
                body.extend(hdr+data+crc)
    check(count and body==original.read_bytes() and h.hexdigest()==want,'png extraction')
    return count

def inventory(path):
    return {str(p.relative_to(path)): None if p.is_dir() else p.read_bytes() for p in path.rglob('*')}

def main(browser,large):
    with tempfile.TemporaryDirectory(prefix="lf-roundtrip-") as td:
        d=Path(td).resolve()
        home=d/'data'
        m=home/'Mixed'
        (m/'空目录').mkdir(parents=True)
        (m/'empty').touch()
        (m/'中文.txt').write_text("synthetic")
        (m/'range.bin').write_bytes(os.urandom((64<<20) if large else 155523))
        expected=inventory(home)
        pw="合成 "+secrets.token_hex(24)+"  "
        arc=d/'standalone'
        made=call("create","--with-recovery-key","--out",arc,m,key=pw)
        rk=made["recovery_key"]
        enc=digest(arc)
        for index,fmt in enumerate(['png','mp4'] if large else ['png','mp4','png','mp4']):
            cover=d/f'public{index}.{fmt}'
            mask=d/f'output{index}.{fmt}'
            if fmt=='png':
                if not index:
                    png(cover)
                else:
                    sp.run(["ffmpeg","-v","error","-f","lavfi","-i","testsrc=size=64x64","-frames:v","1",cover],check=True)
            else:
                video(cover,index==1)
            before=digest(cover)
            result=call('lf-wrap',arc,cover,mask,key=pw)
            check(result['status']=='VERIFIED_ALL' and result['public_cover_authenticated'] is False,'wrap')
            renamed=d/f'renamed{index}.bin'
            shutil.copyfile(mask,renamed)
            check(digest(mask)==digest(renamed),'copy')
            check(call('lf-probe',renamed)['status']=='HEADER_ONLY','probe')
            if fmt=='png':
                count=independent_png(mask,cover,enc)
                for path in (cover,mask):
                    pixels=sp.check_output(['ffmpeg','-v','error','-i',path,'-pix_fmt','rgba','-f','rawvideo','-'])
                    if path==cover:
                        ref=pixels
                    else:
                        check(pixels==ref,'rgba')
                rewritten=d/f'rewrite{index}.png'
                sp.run(['sips','-s','format','png',mask,'--out',rewritten],check=True,stdout=sp.DEVNULL)
            else:
                count=1
                sp.run(['ffmpeg','-v','error','-xerror','-i',mask,'-map','0','-f','null','-'],check=True)
                for position in ("0.1","0.85"):
                    raw=sp.check_output(['ffmpeg','-v','error','-ss',position,'-i',mask,'-frames:v','1','-f','rawvideo','-'])
                    check(len(raw)>0,'video seek')
                rewritten=d/f'rewrite{index}.mp4'
                sp.run(['ffmpeg','-v','error','-i',mask,'-map','0','-c','copy',rewritten],check=True)
            call('lf-probe',rewritten,fail=True)
            bad=d/'bad'
            call('lf-extract',rewritten,bad,key=pw,fail=True)
            call('lf-wrap',arc,mask,bad,key=pw,fail=True)
            call('lf-wrap',arc,cover,arc,key=pw,fail=True)
            call('lf-wrap',arc,cover,cover,key=pw,fail=True)
            call('lf-extract',mask,bad,key='invalid',fail=True)
            call('lf-wrap',arc,cover,bad,'--cancel-file',cover,key=pw,fail=True)
            check(not bad.exists(),"false commit")
            check(before==digest(cover) and digest(arc)==enc,'source changed')
            if not large:
                raw=mask.read_bytes()
                corrupt=d/'broken'
                for variant in (raw[:-1],raw+b'junk',raw[:-14]+bytes([raw[-14]^1])+raw[-13:]):
                    corrupt.write_bytes(variant)
                    call("lf-extract",corrupt,bad,key=pw,fail=True)
                    check(not bad.exists(),"tampered committed")
            for mode,key in [('pw',pw),('rk',rk)]:
                with tempfile.TemporaryDirectory(dir=d) as dest:
                    new=Path(dest)
                    out=new/'standalone'
                    check(call("lf-extract",renamed,out,key=key,mode=mode)['status']=='VERIFIED_ALL','verification')
                    check(digest(out)==enc,'restored archive')
                    call('export','--out-dir',new/'restore',out,key=key,mode=mode)
                    check(inventory(new/'restore')==expected,'tree or contents changed')
                    if browser and index<2:
                        sp.run(['node',BROWSER,HTML,renamed,mode],cwd=new,input=key.encode(),check=True,timeout=180)
                        for what in ('one','all'):
                            with ZipFile(new/(what+'.zip')) as z:
                                data={f.filename.rstrip('/'): None if f.is_dir() else z.read(f) for f in z.infolist()}
                                check(not z.testzip() and len(data)==len(z.infolist()),'duplicate or corrupt')
                                check(data==(expected if what=='all' else {'Mixed/range.bin':expected['Mixed/range.bin']}),'zip')
            print(json.dumps(dict(index=index,format=fmt,cover_sha256=before,segments=count,
                payload_bytes=arc.stat().st_size,output_bytes=mask.stat().st_size,payload_sha256=enc,
                cli=digest(CLI),offline_html=digest(HTML) if browser and index<2 else None,
                copy='PASS',display='PASS',auth_and_export_both='PASS',rewrite='payload lost, rejected',
                browser=browser and index<2)),flush=True)
if __name__=="__main__":
    main("--browser" in sys.argv,"--large" in sys.argv)
