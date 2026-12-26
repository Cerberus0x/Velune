"""Unix synthetic transaction faults, with a private directory per test."""
import hashlib, json, os, resource, secrets, signal, struct, subprocess, sys, tempfile
from pathlib import Path

def check(value, label):
    if not value:
        raise RuntimeError(label)

def sha(p):
    with p.open('rb') as f:
        h = hashlib.sha256()
        while block := f.read(1048576):
            h.update(block)
        return h.hexdigest()

def short_write():
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    resource.setrlimit(resource.RLIMIT_FSIZE, (131072, 131072))

def run(cli):
    key = secrets.token_hex(22).encode()
    with tempfile.TemporaryDirectory(prefix='lf-faults-') as td:
        root = Path(td).resolve()
        plain, arc, cover = (root / name for name in ('synthetic', 'sealed', 'movie.mp4'))
        plain.write_bytes(os.urandom(16 << 20))
        subprocess.run(['ffmpeg','-nostdin','-v','error','-f','lavfi','-i','testsrc2=s=160x96:r=10',
                        '-t','1','-c:v','libx264',cover],check=True)
        subprocess.run([cli,'create','--passphrase-stdin','--out',arc,plain],input=key,capture_output=True,check=True)
        before = [sha(p) for p in (plain, arc, cover)]
        for fault in ['cancel','kill','swap','collision','short','symlink','duplicate','trailing','size','unknown','damaged']:
            case = root/fault
            case.mkdir()
            target, cancel, mask = (case/name for name in ('out','stop','mask'))
            mask.write_bytes(cover.read_bytes())
            cmd = [cli,'lf-wrap','--json',arc,mask,target,'--passphrase-stdin','--cancel-file',cancel]
            if fault == 'symlink':
                target.symlink_to(arc)
            if fault in ['duplicate','trailing','size','unknown','damaged']:
                n = arc.stat().st_size
                marker = b'APATE-LF-FREE-01'
                data = struct.pack('>I4sQ',1,b'free',n+32)+marker+arc.read_bytes()
                variant = {'duplicate': lambda: data+data,'trailing': lambda: data+b'x',
                    'size': lambda: data[:8]+struct.pack('>Q',n+33)+data[16:],
                    'unknown': lambda: data.replace(marker,b'x'*16,1),
                    'damaged': lambda: data[:-1]+bytes([data[-1]^1])}[fault]()
                with mask.open('ab') as f:
                    f.write(variant)
                cmd = [cli,'lf-extract','--json',mask,target,'--passphrase-stdin']
            with subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                    preexec_fn=short_write if fault=='short' else None) as proc:
                proc.stdin.write(key)
                proc.stdin.close()
                proc.stdin = None
                event = b''
                if fault in ['cancel','kill','swap','collision']:
                    event = proc.stderr.readline()
                    check(event.startswith(b'LF write:'), (fault,'stage missing'))
                    if fault == 'cancel':
                        cancel.touch()
                    elif fault == 'kill':
                        proc.kill()
                    elif fault == 'swap':
                        replacement = case/'replacement'
                        replacement.write_bytes(cover.read_bytes())
                        replacement.replace(mask)
                    elif fault == 'collision':
                        target.write_bytes(b'preserve')
                out, err = proc.communicate(timeout=90)
            check(proc.returncode and not out,(fault,'false success'))
            if fault == 'collision':
                check(target.read_bytes()==b'preserve','existing replaced')
            elif fault == 'symlink':
                check(target.is_symlink() and target.resolve()==arc,'link replaced')
            else:
                check(not target.exists(),(fault,'target committed'))
            check([sha(p) for p in (plain,arc,cover)] == before,'source changed')
            leftovers = list(case.glob('.apate.*.tmp'))
            check(len(leftovers)==int(fault=='kill'),(fault,'residue'))
            if fault == 'kill':
                stale = sha(leftovers[0])
                subprocess.run(cmd,input=key,capture_output=True,check=True)
                check(sha(leftovers[0])==stale and target.is_file(),'restart disturbed prior temp')
                error = 'SIGKILL_then_restart'
            else:
                error = json.loads(err.splitlines()[-1])
                check(error['ok'] is False,'error category')
                error = error.get('error',error)
                if isinstance(error,dict):
                    error = {k:v for k,v in error.items() if k in ('kind','code','reason','cleanup','category','status')}
                if fault=='cancel':
                    check(b'cancel' in err.lower(),'not cancelled')
            print(json.dumps(dict(fault=fault,exit=proc.returncode,error=error,temps=len(leftovers),
                cli=sha(cli),archive=before[1],bytes=arc.stat().st_size,result='PASS')),flush=True)

if __name__ == '__main__':
    run(Path(sys.argv[1]).resolve())
