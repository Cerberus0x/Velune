"""Synthetic-only Android to desktop and web, with a fresh device test cache."""

import os
import runpy
import tarfile
import io
import tempfile
import subprocess as sp
import secrets
from pathlib import Path

if not __debug__:
    raise SystemExit("Assertions required")

v = Path(__file__).resolve().parent
lib = runpy.run_path(str(v / "local-recovery.py"))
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


def app(*args):
    return device("exec-out", "run-as", pkg, *args)


assert device("shell", "getprop", "ro.boot.qemu.avd_name").strip() == os.environ.get("APATE_AVD", "Apate_Test_AVD").encode()
assert device("shell", "getconf", "PAGE_SIZE").strip() == b"16384"
with tempfile.TemporaryDirectory() as td:
    d = Path(td)
    m = d / "Mixed"
    (m / "空目录").mkdir(parents=True)
    (m / "empty").touch()
    (m / "中文.txt").write_text("synthetic")
    (m / "range.bin").write_bytes(os.urandom(65537))
    expected = lib["inventory"](d)
    pw = secrets.token_hex(20)
    app("mkdir", area)
    try:
        packet = io.BytesIO()
        with tarfile.open(mode="w", fileobj=packet, format=tarfile.GNU_FORMAT) as tar:
            tar.add(m, arcname="Mixed")
            info = tarfile.TarInfo("pw")
            info.size = len(pw)
            info.mode = 0o600
            tar.addfile(info, io.BytesIO(pw.encode()))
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
        result = device(
            "shell",
            "am",
            "instrument",
            "-w",
            "-e",
            "class",
            pkg + ".vault.VaultInteropTest#createForOtherReaders",
            pkg + ".test/androidx.test.runner.AndroidJUnitRunner",
        )
        assert b"OK (1 test)" in result and b"VaultInteropTest:." in result, result[
            :400
        ]
        archive = app("cat", area + "/android.apate")
        key = app("cat", area + "/handoff").decode()
    finally:
        app("rm", "-rf", area)
    check = lib["check_reader"]
    check.__globals__.update(
        CLI=Path(os.environ["C2_CLI"]),
        HTML=next((v.parent / "web-restorer/dist/2.0.0-lf-lab").glob("*.html")),
    )
    for appname in ["Google Chrome", "Microsoft Edge"]:
        os.environ["APATE_TEST_CHROMIUM"] = os.path.join(
            os.environ.get("APATE_APPS_DIR", "/Applications"), f"{appname}.app", "Contents", "MacOS", appname
        )
        print(appname, flush=True)
        for mode, secret in [("pw", pw), ("rk", key)]:
            check(d, archive, expected, mode, secret, True)
