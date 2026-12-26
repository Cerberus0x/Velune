"""Only sparse parsing probes. Never count this as an encrypted round trip."""
import json,struct,tempfile,subprocess as sp
from pathlib import Path
with tempfile.TemporaryDirectory() as td:
    d=Path(td)
    c=d/'plain.mp4'
    sp.run(['ffmpeg','-v','error','-f','lavfi','-i','testsrc2=s=160x96:r=5','-t','1','-c:v','libx264',c],check=True)
    data=c.read_bytes()
    uid=bytes.fromhex("41504154455642308001617061746532")
    for kind,sizes in [('uuid',[2**31-32]),('uuid',[2**31]),('uuid',[2**32-1]),('uuid',[2**32]),('uuid',[2**32+1]),('free',[2**32+1]),('uuid',[2**30]*5),('uuid',[2**30]*10)]:
        m=d/'m.mp4'
        with m.open('wb') as f:
            f.write(data)
            for n in sizes:
                extra=uid if kind=='uuid' else b''
                total=n+8+len(extra)
                f.write(struct.pack('>I4s',total if total<2**32 else 1,kind.encode()))
                if total>=2**32:f.write(struct.pack('>Q',total+8))
                f.write(extra)
                f.seek(n-1,1)
                f.write(b'x')
        r=sp.run(['ffmpeg','-v','error','-nostdin','-xerror','-i',m,'-f','null','-'],capture_output=True)
        print(json.dumps(dict(sparse=True,kind=kind,segments=len(sizes),per_segment=sizes[0],ffmpeg_code=r.returncode)),flush=True)
