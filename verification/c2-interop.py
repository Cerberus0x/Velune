"""Run from an isolated test environment with a dedicated synthetic AVD."""

import io
import tarfile
import runpy
import os
import subprocess as sp
import tempfile
import zipfile
import secrets
import sys
import json
from pathlib import Path

if not __debug__:
    raise SystemExit("Assertions required")

v = Path(__file__).resolve().parent
make = runpy.run_path(str(v / "c2.py"))["make"]
lib = runpy.run_path(str(v / "lf-masks.py"))
call = lib["call"]
cli = Path(os.environ["C2_CLI"])
call.__globals__.update(CLI=cli)


def zipdata(p):
    with zipfile.ZipFile(p) as z:
        items = {
            f.filename.rstrip("/"): None if f.is_dir() else z.read(f)
            for f in z.infolist()
        }
        assert not z.testzip() and len(items) == len(z.infolist())
        return items


pkg = "com.apate.android"
area = "cache/phase1-probe"


def device(*args, data=None):
    return sp.run(
        [v.parent / "android/scripts/emulator_adb.sh", *args],
        input=data,
        stdout=sp.PIPE,
        check=True,
        timeout=150,
    ).stdout


def android(path, mode, key):
    assert device("shell", "getprop", "ro.boot.qemu.avd_name").strip() == os.environ.get("APATE_AVD", "Apate_Test_AVD").encode()
    assert device("shell", "getconf", "PAGE_SIZE").strip() == b"16384"

    def app(*args):
        return device("exec-out", "run-as", pkg, *args)

    app("mkdir", area)
    try:
        items = [(mode, key.encode()), ("fixture.apate", path.read_bytes())]
        packet = io.BytesIO()
        with tarfile.open(mode="w", fileobj=packet, format=tarfile.USTAR_FORMAT) as tar:
            for name, data in items:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o600
                tar.addfile(info, io.BytesIO(data))
        device(
            "exec-in",
            "run-as",
            pkg,
            "tar",
            "xf",
            "-",
            "-C",
            area,
            data=packet.getvalue(),
        )
        for name, data in items:
            assert (
                app("stat", "-c", "%s", area + "/" + name).strip()
                == str(len(data)).encode()
            )
        log = device(
            "shell",
            "am",
            "instrument",
            "-w",
            "-e",
            "class",
            pkg + ".vault.VaultInteropTest#recoverFixture",
            pkg + ".test/androidx.test.runner.AndroidJUnitRunner",
        )
        assert b"OK (1 test)" in log and b"VaultInteropTest:." in log, log[:480]
        return zipdata(io.BytesIO(app("cat", area + "/fixture.zip")))
    finally:
        app("rm", "-rf", area)


with tempfile.TemporaryDirectory() as td:
    d = Path(td)
    m = d / "data" / "Mixed"
    (m / "空目录").mkdir(parents=True)
    (m / "empty").touch()
    (m / "中文.txt").write_text("synthetic")
    (m / "range.bin").write_bytes(os.urandom(155523))
    expected = lib["inventory"](d / "data")
    pw = secrets.token_hex(18)
    arc = d / "independent"
    rk = call("create", "--with-recovery-key", "--out", arc, m, key=pw)["recovery_key"]
    for ext in "jpg gif mov mkv pdf mp4 png".split():
        cover = d / ("cover." + ext)
        make(cover, 3)
        out = d / ("sample." + ext)
        call("lf-wrap", arc, cover, out, key=pw)
        for target in sys.argv[1:]:
            for mode, key in [("pw", pw), ("rk", rk)]:
                print("running", ext, target, mode, file=sys.stderr, flush=True)
                if target == "Android":
                    assert android(out, mode, key) == expected
                else:
                    env = dict(
                        os.environ,
                        APATE_TEST_CHROMIUM=os.environ.get("APATE_TEST_CHROMIUM") or os.path.join(os.environ.get("APATE_APPS_DIR", "/Applications"), f"{target}.app", "Contents", "MacOS", target),
                    )
                    with tempfile.TemporaryDirectory(dir=d) as tmp:
                        sp.run(
                            ["node", lib["BROWSER"], lib["HTML"], out, mode],
                            cwd=tmp,
                            env=env,
                            input=key.encode(),
                            check=True,
                            timeout=120,
                        )
                        assert zipdata(Path(tmp) / "all.zip") == expected
                        assert zipdata(Path(tmp) / "one.zip") == {
                            "Mixed/range.bin": expected["Mixed/range.bin"]
                        }
                print(
                    json.dumps(
                        dict(
                            platform=target,
                            mode=mode,
                            kind=ext,
                            cli=lib["digest"](cli),
                            mask=lib["digest"](out),
                            entries=len(expected),
                            verified=True,
                        )
                    ),
                    flush=True,
                )
