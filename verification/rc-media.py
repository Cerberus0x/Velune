"""Synthetic cross-format regression for the production CLI. Never reads a user's media."""
from pathlib import Path
import hashlib, os, secrets, struct, subprocess as sp, sys, zlib
root = Path(__file__).resolve().parents[1]
d = Path(sys.argv[1]).resolve()
d.mkdir(exist_ok=True)
os.chdir(d)
def cmd(*args, data=None):
    return sp.run(args, input=data, capture_output=True, check=True, timeout=100).stdout
def make():
    def png(name, depth, kind, adam=False):
        def chunk(tag,b):
            return struct.pack('>I',len(b))+tag+b+struct.pack('>I',zlib.crc32(tag+b))
        parts = [b'\x89PNG\r\n\x1a\n',chunk(b'IHDR',struct.pack('>IIBBBBB',43,29,depth,kind,0,0,int(adam)))]
        if kind==3: parts.append(chunk(b'PLTE', b'\x00\x80\xff\xff\x00\x40'))
        raw = bytearray()
        for x,y,dx,dy in ([(0,0,8,8),(4,0,8,8),(0,4,4,8),(2,0,4,4),(0,2,2,4),(1,0,2,2),(0,1,1,2)] if adam else [(0,0,1,1)]):
            stride = (len(range(x,43,dx))*depth*{0:1,2:3,3:1,4:2,6:4}[kind]+7)//8
            raw.extend((b'\0'+bytes(stride))*len(range(y,29,dy)))
        compressed=zlib.compress(raw)
        parts += [chunk(b'IDAT',compressed[:5]),chunk(b'IDAT',compressed[5:]),chunk(b'IEND',b'')]
        Path(name+'.png').write_bytes(b''.join(parts))
    for args in [('palette',1,3),('palette8',8,3),('adam7',4,3,True),('gray16',16,0),('rgb16',16,2,True),('rgba8',8,6),('ga16',16,4),('gray2',2,0)]:
        png(*args)
    ppm=b'P6\n192 108\n255\n'+bytes(i for y in range(108) for x in range(192) for i in (x,y*2,116))
    for name,options in [('baseline',[]),('progressive',['-progressive']),('gray',['-grayscale','-progressive']),('restart',['-restart','2B']),('arithmetic',['-arithmetic']),('arithmeticP',['-arithmetic','-progressive']),('optimized',['-optimize','-sample','1x1'])]:
        Path(name+'.jpg').write_bytes(cmd('cjpeg',*options,data=ppm))
    b=Path('progressive.jpg').read_bytes()
    for name,token in [('metadata',b'\xff\xe1\0\x0cExif\0\0test'),('vendor',b'\xff\xef\0\x08camera')]:
        Path(name+'.jpeg').write_bytes(b[:2]+token+b[2:])
    Path('padded.jpg').write_bytes(b+bytes(32))
    Path('static.gif').write_bytes(b'GIF87a\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff\x2c\0\0\0\0\x01\0\x01\0\0\x02\x02\x44\x01\0\x3b')
    for name,codec,args in [
        ('animation.gif','gif',[]),('fast.mp4','libx264',['-movflags','+faststart']),
        ('hvc1.mov','libx265',['-tag:v','hvc1','-x265-params','pools=1']),
        ('hev1.mp4','libx265',['-tag:v','hev1','-x265-params','pools=1']),
        ('classic.mov','libx264',[]),('brand.mp4','libx264',['-brand','iso6']),
        ('vp9.mp4','libvpx-vp9',[]),('prores.mov','prores_ks',[]),
        ('av1.mp4','libsvtav1',['-preset','12']),('camera.mov','mjpeg',[]),
        ('standard.mkv','libx264',[]),('nocrc.mkv','libx264',['-write_crc32','0']),
        ('stream.mp4','libx264',['-movflags','+empty_moov+frag_keyframe+default_base_moof'])]:
        cmd('ffmpeg','-y','-loglevel','error','-f','lavfi','-i','testsrc2=s=192x108:r=5','-frames:v','5','-threads','2','-c:v',codec,*args,name)
    Path('page.pdf').write_bytes((root/'android/app/src/main/assets/covers/moon.pdf').read_bytes())
    b=Path('fast.mp4').read_bytes()
    Path('multi.mp4').write_bytes(b+struct.pack('>I4sI',12,b'mdat',0))
    Path('large.mp4').write_bytes(b+struct.pack('>I4s', (17<<20)+8,b'free')+bytes(17<<20))
    b=Path('baseline.jpg').read_bytes()
    Path('large.jpg').write_bytes(b[:2]+(b'\xff\xfe\xff\xff'+b'x'*65533)*260+b[2:])
    Path('many.jpg').write_bytes(cmd('cjpeg','-scans',str(Path('scan.txt').resolve()),data=ppm)) if Path('scan.txt').exists() else None
def digest(p): return hashlib.sha256(p.read_bytes()).digest()
def test(cli, baseline):
    secret=secrets.token_hex(12).encode()
    def invoke(*args):
        return sp.run([cli,*args,'--passphrase-stdin'],input=secret,capture_output=True,timeout=80)
    def frames(p):
        if p.suffix=='.pdf':return b''
        if p.suffix in ('.jpg','.jpeg'):return cmd('djpeg',p)
        return cmd('ffmpeg','-v','error','-i',p,'-map','0:v:0','-f','framemd5','-')
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        t=Path(td)
        files=sorted(p for p in Path('.').iterdir() if p.is_file() and p.suffix!='.txt')
        src=t/'all.apate'
        assert invoke('create','--out',src,*files).returncode==0
        assert invoke('export','--out-dir',t/'all',src).returncode==0
        assert all(digest(p)==digest(t/'all'/p.name) for p in files)
        print('Encrypted as contents, exact export:',len(files),flush=True)
        arc=t/'test.apate'
        assert invoke('create','--out',arc,'progressive.jpg').returncode==0
        rejected=[]
        for f in files:
            before=digest(f)
            out=t/f.name
            result=invoke('wrap','--input',arc,'--cover',f,'--out',out)
            assert digest(f)==before
            if result.returncode:
                assert not out.exists()
                print(f,'rejected',result.returncode,flush=True); rejected.append(f.name); continue
            dest=t/(f.name+'-export')
            assert invoke('export','--out-dir',dest,out).returncode==0,f
            assert digest(dest/'progressive.jpg')==digest(Path('progressive.jpg')),f
            assert frames(f)==frames(out),f
            assert invoke('wrap','--input',arc,'--cover',out,'--out',t/'double').returncode!=0 and not (t/'double').exists(), f
            print(f,'OK',flush=True)
        print('Rejected:',rejected,flush=True)
        if baseline: return
        assert not rejected
        def wrap(file,out,*extra):
            return invoke('wrap','--input',arc,'--cover',file,'--out',out,*extra)
        def reject(file,*args):
            out=t/'no-output'
            assert wrap(file,out,*args).returncode and not out.exists(),file
        for name in ['progressive.jpg','palette.png','animation.gif','fast.mp4','classic.mov','standard.mkv','page.pdf']:
            damaged=t/('cut-'+name)
            damaged.write_bytes(Path(name).read_bytes()[:-2])
            reject(damaged)
        reject(damaged,'--jpeg-still')
        reject('fast.mp4','--jpeg-still')
        reject(t/'baseline.jpg','--jpeg-still')
        damaged.write_bytes(Path('progressive.jpg').read_bytes()[:-2])
        reject(damaged,'--jpeg-still')
        fragment=bytearray(Path('stream.mp4').read_bytes())
        pos=fragment.index(b'trun')
        flags=int.from_bytes(fragment[pos+4:pos+8],'big')
        assert flags&512 and flags&1
        stride=4*bin(flags&0xf00).count('1')
        size=pos+16+4*bool(flags&4)+4*bool(flags&256)+stride
        fragment[size:size+4]=b'\xff'*4
        damaged.write_bytes(fragment)
        reject(damaged)
        print('Truncation, invalid fragment sizes, nested covers and wrong still type rejected')
        main=Path('progressive.jpg').read_bytes()
        for label,tail in [('motion',Path('fast.mp4').read_bytes()),('gain',Path('gray.jpg').read_bytes())]:
            file=t/(label+'.jpg')
            data=main[:2]+b'\xff\xe2\x00\x08MPF\x00xx'+b'\xff\xfe\x00\x04\xff\xd9'+main[2:]+tail
            file.write_bytes(data)
            reject(file)
            out=t/(label+'-still.jpg')
            assert wrap(file,out,'--jpeg-still').returncode==0
            assert file.read_bytes()==data and tail not in out.read_bytes() and b'MPF\0xx' not in out.read_bytes()
            assert frames(out)==frames(Path('progressive.jpg'))
            assert invoke('export','--out-dir',t/label,out).returncode==0
            assert (t/label/'progressive.jpg').read_bytes()==main
            print(label,'JPG main image and original contents OK')
if __name__=='__main__':
    if sys.argv[2]=='generate':
        Path('scan.txt').write_text('0; 1; 2;')
        make()
    else:test(sys.argv[2],len(sys.argv)>3)
