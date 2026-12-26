"""Exact segmentation boundaries and unsupported public layouts, synthetic only."""

import os
import json
import tempfile
import runpy
import secrets
from pathlib import Path

if not __debug__:
    raise SystemExit("Assertions required")

v = Path(__file__).resolve().parent
lib = runpy.run_path(str(v / "lf-masks.py"))
sha, call = lib["digest"], lib["call"]
cli = Path(os.environ["C2_CLI"])
call.__globals__["CLI"] = cli
make = runpy.run_path(str(v / "c2.py"))["make"]
with tempfile.TemporaryDirectory() as t:
    d = Path(t)
    os.chdir(d)
    pw = secrets.token_hex(24)
    src = Path("x")
    formats = "jpg gif mov mkv pdf png mp4".split()
    covers = [Path("base." + x) for x in formats]
    for p in covers:
        make(p, 4)

    def create(n, path):
        src.write_bytes(os.urandom(n))
        call("create", "--chunk-size", "1048576", "--out", path, src, key=pw)

    create(1, Path("calibration"))
    fixed = Path("calibration").stat().st_size - 1
    for i, n in enumerate(
        [0, 1] + [v - fixed for v in (65535, 65536, 65537)] + [65535, 65536, 65537]
    ):
        arc = Path("snapshot" + str(i))
        create(n, arc)
        size = arc.stat().st_size
        start = sha(src)
        enc = sha(arc)
        for cover in covers:
            tag = cover.suffix + str(i)
            out = Path("out" + tag)
            back = Path("back" + tag)
            dest = Path("tree" + tag)
            before = sha(cover)
            assert call("lf-wrap", arc, cover, out, key=pw)["status"] == "VERIFIED_ALL"
            assert (
                call("lf-extract", out, back, key=pw)["status"] == "VERIFIED_ALL"
                and sha(back) == enc
            )
            call("export", "--out-dir", dest, back, key=pw)
            assert (
                sha(dest / "x") == sha(src) == start
                and sha(cover) == before
                and sha(arc) == enc
            )
            print(
                json.dumps(
                    dict(
                        source_bytes=n,
                        payload_bytes=size,
                        kind=cover.suffix,
                        snapshot=enc,
                        cli=sha(cli),
                        exact=True,
                    )
                ),
                flush=True,
            )
    for ext, multiple in [("gif", 255 * 4), ("jpg", 65519), ("png", 65532)]:
        cover = Path("base." + ext)
        for offset in [-1, 0, 1]:
            arc = Path(ext + str(offset))
            create(multiple + offset - fixed, arc)
            assert arc.stat().st_size == multiple + offset
            out = arc.with_suffix(".wrapped")
            back = arc.with_suffix(".back")
            call("lf-wrap", arc, cover, out, key=pw)
            call("lf-extract", out, back, key=pw)
            assert sha(arc) == sha(back)
            print(
                json.dumps(
                    dict(
                        kind=ext,
                        segment_boundary=multiple,
                        offset=offset,
                        exact=True,
                        snapshot=sha(arc),
                    )
                ),
                flush=True,
            )
    for p in covers:
        data = p.read_bytes()
        for z in [data[:-1], data[:18]]:
            broken = Path("broken")
            broken.write_bytes(z)
            call("lf-wrap", arc, broken, "bad", key=pw, fail=True)
            assert not Path("bad").exists()
    for name in [
        b"/ByteRange",
        b"/Sig",
        b"/Encrypt",
        b"/EmbeddedFile",
        b"/Prev",
        b"/JavaScript",
    ]:
        data = Path("base.pdf").read_bytes()
        broken.write_bytes(data.replace(b"/MediaBox", name.ljust(9, b" ")))
        call("lf-wrap", arc, broken, "bad", key=pw, fail=True)
        assert not Path("bad").exists()
    print(json.dumps(dict(unsupported=20, no_target=True)), flush=True)
