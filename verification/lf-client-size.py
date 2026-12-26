"""Synthetic 1 GiB client probe. Dedicated LF-R1 test AVD and offline browser only."""
import hashlib, json, os, runpy, secrets, shutil, subprocess as sp, sys, tempfile
from pathlib import Path
from zipfile import ZipFile

here = Path(__file__).resolve().parent
lib = runpy.run_path(str(here/'lf-masks.py'))
call, digest, check = (lib[k] for k in ('call','digest','check'))
cli = Path(sys.argv[1]).resolve()
call.__globals__['CLI'] = cli
wrapper = here.parent/'android/scripts/emulator_adb.sh'
pkg = 'com.apate.android'
area = 'cache/lf-size'

def device(*cmd, stdin=None, timeout=900):
    return sp.run([wrapper,*cmd], stdin=stdin, stdout=sp.PIPE, timeout=timeout, check=True).stdout

def on_device(d):
    check(device('shell','getprop','ro.boot.qemu.avd_name').strip()==os.environ.get('APATE_AVD','Apate_Test_AVD').encode(),'wrong emulator')
    check(device('shell','getconf','PAGE_SIZE').strip()==b'16384','wrong page size')
    def app(*args):
        return device('exec-out','run-as',pkg,*args)
    app('mkdir',area)
    try:
        names=['digest','pw','rk','foreign']
        with sp.Popen(['tar','-c','-f','-','-C',d,*names],stdout=sp.PIPE,
                      env=dict(os.environ, COPYFILE_DISABLE='1')) as tar:
            device('exec-in','run-as',pkg,'tar','xf','-','-C',area,stdin=tar.stdout)
            check(tar.wait(timeout=30)==0,'archive transfer')
        for filename in names:
            actual=app('stat','-c','%s',area+'/'+filename).strip()
            check(actual==str((d/filename).stat().st_size).encode(),'short transfer '+filename)
        result = device('shell','am','instrument','-w','-e','class',pkg+'.vault.LargeReadTest',
                        pkg+'.test/androidx.test.runner.AndroidJUnitRunner').decode()
        check('OK (1 test)' in result and 'FAILURES' not in result and 'LargeReadTest:.' in result,result[:1100])
    finally:
        app('rm','-rf',area)

with tempfile.TemporaryDirectory(prefix='lf-device-') as td:
    d = Path(td).resolve()
    check(shutil.disk_usage(d).free>8*(1<<30),'volume reserve')
    tree = d/'Synthetic'
    tree.mkdir()
    large = tree/'large.bin'
    small = tree/'range.bin'
    small.write_bytes(os.urandom(65537))
    h=hashlib.sha256()
    with large.open('wb') as f:
        for _ in range(1024):
            b=os.urandom(1<<20)
            h.update(b)
            check(f.write(b)==len(b),'short fixture write')
    (d/'digest').write_bytes(h.digest())
    pw=secrets.token_hex(20)
    arc=d/'data'
    rk=call('create','--chunk-size','65536','--with-recovery-key','--out',arc,tree,key=pw)['recovery_key']
    check(digest(large)==h.hexdigest(),'source drift')
    large.unlink()
    cover=d/'video.mp4'
    lib['video'](cover,True)
    mask=d/'foreign'
    call('lf-wrap',arc,cover,mask,key=pw)
    evidence=dict(input_bytes=1<<30,sha256=h.hexdigest(),payload_bytes=arc.stat().st_size,payload_sha256=digest(arc),
                  output_bytes=mask.stat().st_size,cover_sha256=digest(cover),cli=digest(cli),html=digest(lib['HTML']))
    print(json.dumps(evidence),flush=True)
    arc.unlink()
    (d/'pw').write_text(pw)
    (d/'rk').write_text(rk)
    errors=[]
    for client in sys.argv[2:]:
        try:
            if client=='android':
                on_device(d)
            elif client=='chrome':
                sp.run(['node',here/'lf-client-size.cjs',lib['HTML'],mask],input=pw.encode(),check=True,cwd=d,timeout=900)
                with ZipFile(d/'one.zip') as z:
                    check(z.namelist()==['Synthetic/range.bin'] and z.read(z.namelist()[0])==small.read_bytes(),'ZIP')
            else:
                raise ValueError('unknown client')
            print(json.dumps(dict(client=client,result='PASS')),flush=True)
        except Exception as exc:
            errors.append((client,type(exc).__name__,str(exc)[:360] if isinstance(exc,RuntimeError) else ''))
            print(json.dumps(dict(client=client,result='FAIL',detail=errors[-1])),flush=True)
    check(not errors, 'client failure')
