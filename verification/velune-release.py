"""Exercise the public commands with all seven shipped Android covers."""
from pathlib import Path
import sys, secrets, tempfile, subprocess, json

tool = Path(sys.argv[1]).resolve()
covers = Path(__file__).resolve().parents[1]/'android/app/src/main/assets/covers'
with tempfile.TemporaryDirectory() as folder:
    root = Path(folder).resolve()
    secret = secrets.token_hex(22).encode()
    original = secrets.token_bytes(131079)
    (root/'range.bin').write_bytes(original)

    def run(*args, pw=secret, fail=False):
        result = subprocess.run([tool, *args, '--json', '--passphrase-stdin'], cwd=root, input=pw, capture_output=True)
        assert (result.returncode != 0) == fail, (args[0], result.returncode)
        assert secret not in result.stdout + result.stderr
        if not fail:
            assert json.loads(result.stdout)['ok']

    run('create','--out','test.velune','range.bin')
    for ext in 'jpg png gif mp4 mov mkv pdf'.split():
        name = 'result.'+ext
        wrap = ['wrap','--input','test.velune','--cover',covers/('moon.'+ext),'--out',name]
        run(*wrap,pw=b'incorrect',fail=True)
        assert not (root/name).exists()
        run(*wrap)
        saved = (root/name).read_bytes()
        run(*wrap,fail=True)
        assert (root/name).read_bytes() == saved
        run('verify',name)
        run('export','--out-dir',ext,name)
        assert (root/ext/'range.bin').read_bytes() == original
        print(ext,'wrap, wrong password, no overwrite, verify and exact export OK')
    for name, target in [('extract-velune','Velune.velune'), ('extract-apate','legacy.apate')]:
        options = [] if name == 'extract-velune' else ['--out',target]
        run(name,'--in','result.mp4',*options)
        assert (root/target).read_bytes() == (root/'test.velune').read_bytes()
        run('verify',target)
        print(name,'exact MP4 extraction OK')
