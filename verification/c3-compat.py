"""Synthetic Python to Rust interoperability. For the reverse direction use c2-compat.py. No user files, no key material in results."""

import os, hashlib, json, subprocess as sp, secrets, tempfile
from pathlib import Path
from c3_fixture import generate

if not __debug__:
    raise SystemExit("Assertions required")
cli = Path(os.environ["C2_CLI"]).resolve()


def sha(b):
    return hashlib.sha256(b).hexdigest()


with tempfile.TemporaryDirectory() as scratch:
    home = Path(scratch)
    for low in (False, True):
        for recovery in (False, True):
            pw = (" 合成" + secrets.token_hex(22) + " ").encode()
            data, rk, items = generate(pw, low, recovery)
            path = home / "synthetic.apate"
            path.write_bytes(data)
            for key in (False, True) if recovery else (False,):

                def run(*args, fail=False):
                    flags = (
                        ["--recovery-key-env", "C3_KEY"]
                        if key
                        else ["--passphrase-stdin"]
                    )
                    p = sp.run(
                        [cli, *args, "--json", *flags],
                        env=dict(os.environ, C3_KEY=rk if key else ""),
                        input=b"" if key else pw,
                        capture_output=True,
                        timeout=60,
                    )
                    if fail:
                        report = json.loads(p.stdout)
                        assert (
                            p.returncode == 3
                            and report["ok"] is False
                            and report["status"] == "FAILED"
                            and report["first_failure"]["error_name"] == "AUTH_FAILED"
                        )
                    else:
                        assert p.returncode == 0, (p.returncode, p.stderr[-220:])

                run("verify", path)
                dest = home / f"out{int(low)}{int(recovery)}{int(key)}"
                run("export", path, "--out-dir", dest)
                actual = {
                    p.relative_to(dest).as_posix(): None
                    if p.is_dir()
                    else p.read_bytes()
                    for p in dest.rglob("*")
                }
                assert actual == items, (list(actual), list(items))
                edited = home / "changed"
                edited.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
                run("verify", edited, fail=True)
                print(
                    json.dumps(
                        dict(
                            direction="Python to Rust",
                            low=low,
                            slots=1 + int(recovery),
                            mode="rk" if key else "pw",
                            entries=len(items),
                            sha256=sha(data),
                            cli=sha(cli.read_bytes()),
                            verified=True,
                            changed_rejected=True,
                        )
                    ),
                    flush=True,
                )
