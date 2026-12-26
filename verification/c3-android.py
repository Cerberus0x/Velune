"""Fresh synthetic Android writes. Verify only on the dedicated C3 16 KiB emulator."""

import hashlib, io, json, os, runpy, secrets, subprocess as sp, tarfile, tempfile, zipfile
from pathlib import Path

if not __debug__:
    raise SystemExit("Assertions required")
v = Path(__file__).resolve().parent
lib = runpy.run_path(str(v / "lf-masks.py"))
call = lib["call"]
cli = Path(os.environ["C2_CLI"]).resolve()
call.__globals__["CLI"] = cli
pkg = "com.apate.android"
area = "cache/cover-check"


def device(*args, data=None):
    return sp.run(
        [v.parent / "android/scripts/emulator_adb.sh", *args],
        input=data,
        capture_output=True,
        check=True,
        timeout=420,
    ).stdout


def app(*args):
    return device("exec-out", "run-as", pkg, *args)


assert device("shell", "getprop", "ro.boot.qemu.avd_name").strip() == os.environ.get("APATE_AVD", "Apate_Test_AVD").encode()
assert device("shell", "getconf", "PAGE_SIZE").strip() == b"16384"
with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    m = d / "Mixed"
    (m / "空目录").mkdir(parents=True)
    (m / "empty").touch()
    (m / "中文.txt").write_text("synthetic")
    (m / "range.bin").write_bytes(os.urandom(155523))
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
        log = device(
            "shell",
            "am",
            "instrument",
            "-w",
            "-e",
            "class",
            pkg + ".vault.CoverInteropTest#sevenTemplates",
            pkg + ".test/androidx.test.runner.AndroidJUnitRunner",
        )
        assert b"OK (1 test)" in log and b"CoverInteropTest:." in log, log[:1100]
        archive = app("cat", area + "/phone.velune")
        rk = app("cat", area + "/rk").decode()
        for ext in "jpg gif mov mkv pdf mp4 png".split():
            source = d / ("copy." + ext)
            source.write_bytes(app("cat", area + "/copy." + ext))
    finally:
        app("rm", "-rf", area)
    for ext in "jpg gif mov mkv pdf mp4 png".split():
        source = d / ("copy." + ext)
        for mode, key in [("pw", pw), ("rk", rk)]:
            target = d / (ext + mode + ".apate")
            call("lf-extract", source, target, key=key, mode=mode)
            assert target.read_bytes() == archive
            dest = d / (ext + mode)
            call("export", target, "--out-dir", dest, key=key, mode=mode)
            assert lib["inventory"](dest) == expected
            for appname in ["Google Chrome", "Microsoft Edge"]:
                env = dict(
                    os.environ,
                    APATE_TEST_CHROMIUM=os.path.join(os.environ.get("APATE_APPS_DIR", "/Applications"), f"{appname}.app", "Contents", "MacOS", appname),
                )
                with tempfile.TemporaryDirectory(dir=d) as td:
                    sp.run(
                        ["node", lib["BROWSER"], lib["HTML"], source, mode],
                        input=key.encode(),
                        cwd=td,
                        env=env,
                        check=True,
                        timeout=180,
                    )
                    for name, want in [
                        ("all", expected),
                        ("one", {"Mixed/range.bin": expected["Mixed/range.bin"]}),
                    ]:
                        with zipfile.ZipFile(Path(td) / (name + ".zip")) as z:
                            items = {
                                f.filename.rstrip("/"): None
                                if f.is_dir()
                                else z.read(f)
                                for f in z.infolist()
                            }
                            assert len(items) == len(z.infolist()) and items == want
                print(
                    json.dumps(
                        dict(
                            source="Android",
                            kind=ext,
                            mode=mode,
                            platform=appname,
                            zip_match=True,
                            cli_match=True,
                            mask=lib["digest"](source),
                            snapshot=hashlib.sha256(archive).hexdigest(),
                        )
                    ),
                    flush=True,
                )
