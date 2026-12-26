"""Local cover variants. Decode, metadata, copy, remux and authenticated recovery."""
import json, os, runpy, secrets, shutil, struct, subprocess, sys, tempfile
from pathlib import Path

here = Path(__file__).resolve().parent
lib = runpy.run_path(str(here/'lf-masks.py'))
call, digest, check = (lib[k] for k in ('call','digest','check'))
cli = Path(sys.argv[1]).resolve()
call.__globals__['CLI'] = cli

def ff(*args):
    return subprocess.check_output(['ffmpeg','-nostdin','-v','error','-xerror',*args],timeout=45)

def streams(path):
    return json.loads(subprocess.check_output(['ffprobe','-v','error','-show_streams','-of','json',path]))['streams']

with tempfile.TemporaryDirectory(prefix='lf-profiles-') as td:
    d = Path(td).resolve()
    pw = secrets.token_hex(20)
    source = d/'synthetic'
    source.write_bytes(os.urandom(132000))
    arc = d/'data'
    call('create','--out',arc,source,key=pw)
    png = d/'rgba.png'
    lib['png'](png)
    raw = png.read_bytes()
    png.write_bytes(raw[:33]+lib['chunk'](b'gAMA',struct.pack('>I',45455))+lib['chunk'](b'sRGB',b'\0')+raw[33:])
    text = d/'caption.srt'
    text.write_text('1\n00:00:00,100 --> 00:00:00,800\nLocal synthetic caption\n')
    art = d/'art.jpg'
    ff('-f','lavfi','-i','testsrc2=s=64x64','-frames:v','1',art)
    for index,brand in enumerate(['rgba','mp41','mp42','iso2','avc1','isom']):
        folder = d/brand
        folder.mkdir()
        cover = folder/('color.png' if not index else 'movie.mp4')
        mask = folder/('mixed'+cover.suffix)
        if index:
            ff('-f','lavfi','-i','testsrc2=s=176x144:r=12','-f','lavfi','-i','sine=frequency=880',
               '-i',text,'-i',art,'-t','1','-map','0:v','-map','1:a','-map','2:s','-map','3:v',
               '-c:v:0','mpeg4' if index==1 else 'libx264','-c:a','aac','-c:s','mov_text',
               '-c:v:1','copy','-disposition:v:1','attached_pic','-brand',brand,
               *(['-movflags','faststart'] if index%2 else []),cover)
            check(cover.read_bytes()[8:12].decode()==brand,'brand')
        else:
            shutil.copyfile(png,cover)
        before=digest(cover)
        check(call('lf-wrap',arc,cover,mask,key=pw)['status']=='VERIFIED_ALL','wrap')
        copied=folder/'renamed.bin'
        shutil.copyfile(mask,copied)
        check(digest(mask)==digest(copied),'raw copy')
        check(digest(cover)==before,'public source')
        output=folder/'extracted'
        check(call('lf-extract',copied,output,key=pw)['status']=='VERIFIED_ALL','extract')
        check(digest(output)==digest(arc),'payload')
        if index:
            rows = streams(mask)
            check(any(x['disposition']['attached_pic'] for x in rows),'picture stream')
            check(any(x['codec_name']=='mov_text' for x in rows),'caption stream')
            check(ff('-i',cover,'-map','0:v:0','-map','0:a','-f','framemd5','-')==
                  ff('-i',mask,'-map','0:v:0','-map','0:a','-f','framemd5','-'),'decoded data')
            rewritten=folder/'remux.mp4'
            ff('-i',mask,'-map','0','-c','copy',rewritten)
        else:
            check(ff('-i',cover,'-pix_fmt','rgba','-f','rawvideo','-')==
                  ff('-i',mask,'-pix_fmt','rgba','-f','rawvideo','-'),'transparency')
            check(lib['independent_png'](mask,cover,digest(arc))>1,'segments')
            rewritten=folder/'rewrite.png'
            ff('-i',mask,rewritten)
        call('lf-probe',rewritten,fail=True)
        print(json.dumps(dict(brand=brand,covered_bytes=mask.stat().st_size,payload_bytes=arc.stat().st_size,
            cover_sha256=before,payload_sha256=digest(arc),cli=digest(cli),result='PASS',rewrite='rejected')),flush=True)
