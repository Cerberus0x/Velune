"""Check both command names against synthetic files without persisting credentials."""
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import secrets
import subprocess
import sys

tools = [Path(p).resolve() for p in sys.argv[1:]]
if len(tools) != 2:
    raise SystemExit("Pass paths to velune and apate-cli")
with TemporaryDirectory() as tmp:
    folder = Path(tmp).resolve()
    photo = folder / 'sunset.jpg'
    photo.write_bytes(Path("web-restorer/src/velune/assets/covers/moon.jpg").read_bytes())
    password = secrets.token_hex().encode()

    def call(tool, *args, secret=password, status=0):
        result = subprocess.run([tool, *args], cwd=folder, input=secret, capture_output=True)
        assert result.returncode == status, (args[0], result.returncode)
        assert password not in result.stderr + result.stdout
        if not status:
            assert not result.stderr
        return result.stdout if not status else result.stderr

    for tool in tools:
        assert call(tool, '--version').startswith(b'Velune ')
        assert '原件传输' in call(tool, '--help-zh').decode()
    common = ['--passphrase-stdin', 'trip.velune']
    created = json.loads(call(tools[0], 'create', '--json', '--passphrase-stdin',
                              '--out', 'trip.velune', '--with-recovery-key', 'sunset.jpg'))
    assert created['ok'] and created['recovery_key']
    for args in [['inspect', '--json', 'trip.velune'], ['ls', '--json', *common],
                 ['verify', '--json', *common]]:
        x, y = [call(tool, *args) for tool in tools]
        assert x == y and json.loads(x)['ok']
    for tool in tools:
        error = json.loads(call(tool, 'verify', '--json', *common, status=3, secret=b'invalid'))
        assert error['error_code'] == 3 and not error['ok']
    call(tools[1], 'export', '--dry-run', '--out-dir', 'restored', *common)
    assert not (folder / 'restored').exists()
    call(tools[1], 'export', '--out-dir', 'restored', *common)
    assert photo.read_bytes() == (folder / 'restored/sunset.jpg').read_bytes()
    item = json.loads(call(tools[1], 'ls', '--json', *common))['items'][0]
    assert call(tools[0], 'read-at', '--offset', '0', '--len', '32',
                '--object-id', str(item['object_id']), *common) == photo.read_bytes()[:32]
    print('PASS: version, help, create, inspect, list, verify, wrong password, dry run, export, raw read')
