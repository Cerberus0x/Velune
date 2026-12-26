"""Physical synthetic I/O only. No source pathname or credential in the results."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import secrets
import shutil
import struct
import subprocess as sp
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
G = 1 << 30
SIZES = {"s1": 1 << 26, "s2": G, "s3a": 4*G-1, "s3b": 4*G,
         "s3c": 4*G+1, "s4": 10*G}
BLOCK = 1 << 20

def require(ok, what):
    if not ok:
        raise RuntimeError(what)

def sha(path, start=0, length=None):
    h = hashlib.sha256()
    with path.open("rb") as f:
        f.seek(start)
        while length is None or length:
            chunk = f.read(BLOCK if length is None else min(BLOCK, length))
            if not chunk:
                break
            h.update(chunk)
            if length is not None:
                length -= len(chunk)
    require(not length, 'truncated input')
    return h.hexdigest()

def make_cover(path, fast=True):
    sp.run(["ffmpeg","-nostdin","-v","error","-f","lavfi","-i","testsrc2=s=160x96:r=12",
            "-f","lavfi","-i","sine=frequency=331","-t","1","-c:v","libx264","-g","4",
            "-c:a","aac",*(["-movflags","+faststart"] if fast else []),path], check=True)

def check_box(path, cover, n, expected):
    offset=cover.stat().st_size
    require(sha(path,0,offset)==sha(cover), "public bytes")
    with path.open("rb") as f:
        f.seek(offset)
        size,typ=struct.unpack(">I4s",f.read(8))
        require(typ==(b"free" if n>G else b"uuid"),"unexpected carrier")
        large=size==1
        if large:
            size,=struct.unpack(">Q",f.read(8))
        require(f.read(16)==(b"APATE-LF-FREE-01" if n>G else bytes.fromhex("41504154455642308001617061746532")),"uuid")
        pos=f.tell()
    require(large==(n>G) and pos+n==offset+size==path.stat().st_size,"size/header")
    require(sha(path,pos,n)==expected,"independent MP4 payload")
    return large

def measure(tool,key,target):
    wall_start=time.monotonic()
    with tempfile.TemporaryDirectory(prefix="lf-scale-") as td:
        d=Path(td).resolve()
        require(shutil.disk_usage(d).free > 2*target+3*G,"space for synthetic pair")
        initial_free=shutil.disk_usage(d).free
        secret=secrets.token_hex(24)
        durations={}
        def call(cmd,*args):
            before=resource.getrusage(resource.RUSAGE_CHILDREN)
            start=time.monotonic()
            result=sp.run([tool,cmd,"--json","--passphrase-stdin",*args],input=secret.encode(),
                          cwd=d,capture_output=True,timeout=1500)
            after=resource.getrusage(resource.RUSAGE_CHILDREN)
            if result.returncode:
                raise RuntimeError((cmd,result.returncode,result.stderr[-300:].decode(errors='replace')))
            durations[cmd]={"seconds":round(time.monotonic()-start,3),
                            "cpu_s":round(after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,3)}
            return json.loads(result.stdout)
        source=d/"sample.bin"
        archive=d/"candidate"
        cover=d/"synthetic.mp4"
        make_cover(cover,key!="s3b")
        # Calibrate header and manifest length with same filename and one nonempty chunk.
        source.write_bytes(b"x")
        def create():
            call("create","--chunk-size",str(BLOCK),"--out",archive,source)
        create()
        fixed=archive.stat().st_size-1-16
        archive.unlink()
        plain=target-fixed-16*((target-fixed+BLOCK-1)//BLOCK)
        require(plain+fixed+16*((plain+BLOCK-1)//BLOCK)==target,"cannot realize size")
        h=hashlib.sha256()
        with source.open("wb") as f:
            left=plain
            while left:
                chunk=os.urandom(min(left,BLOCK))
                h.update(chunk)
                require(f.write(chunk)==len(chunk),"short fixture write")
                left-=len(chunk)
            f.flush()
            os.fsync(f.fileno())
        original=h.hexdigest()
        create()
        require(archive.stat().st_size==target and sha(source)==original,"size or source drift")
        enc=sha(archive)
        # Only remove this test's generated data. The external reference digest stays live.
        source.unlink()
        mask=d/"renamed.bin"
        require(call("lf-wrap",archive,cover,mask)["status"]=="VERIFIED_ALL","wrap status")
        large=check_box(mask,cover,target,enc)
        require(sha(archive)==enc,"archive drift")
        archive.unlink()
        playback=sp.run(["ffmpeg","-v","error","-xerror","-nostdin","-i",mask,"-f","null","-"],capture_output=True).returncode
        restored=d/"unwrapped"
        require(call("lf-extract",mask,restored)["status"]=="VERIFIED_ALL","extract status")
        require(sha(restored)==enc,"extracted payload")
        output=mask.stat().st_size
        mask.unlink()
        call("export","--out-dir",d/"new",restored)
        out=d/"new"/source.name
        require(out.stat().st_size==plain and sha(out)==original,"original content")
        peak=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        return dict(level=key,source_bytes=plain,payload_bytes=target,output_bytes=output,
                    source_sha256=original,payload_sha256=enc,cover_sha256=sha(cover),
                    cli_sha256=sha(tool),large_header=large,readback_payload_bytes=target,
                    measured_file_bytes=dict(source_written=plain,archive_written=target,mask_written=output,
                        independent_cover_read=cover.stat().st_size,independent_payload_read=target,
                        extracted_written=restored.stat().st_size,exported_written=out.stat().st_size,
                        extracted_sha256_read=target,exported_sha256_read=plain),
                    initial_free_bytes=initial_free,wall_seconds=round(time.monotonic()-wall_start,3),
                    peak_pair_bytes=target+output,peak_child_rss_bytes=peak if sys.platform=="darwin" else peak*1024,
                    timing=durations,wrap_MiB_s=round(target/BLOCK/durations["lf-wrap"]["seconds"],2),
                    playback_exit=playback,result="PASS" if playback==0 else "FAIL")

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("level",choices=SIZES)
    p.add_argument("--cli",type=Path,default=ROOT/"core/target/release/apate-cli")
    a=p.parse_args()
    print(json.dumps(measure(a.cli.resolve(),a.level,SIZES[a.level]),indent=2))
