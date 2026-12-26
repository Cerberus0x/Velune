"""Synthetic public content, EXIF, color profile, animation and seek checks."""

import os
import json
import struct
import runpy
import tempfile
import secrets
from pathlib import Path

if not __debug__:
    raise SystemExit("Assertions required")

v = Path(__file__).resolve().parent
lib = runpy.run_path(str(v / "lf-masks.py"))
call = lib["call"]
cli = Path(os.environ["C2_CLI"])
call.__globals__.update(CLI=cli)
tools = runpy.run_path(str(v / "c2.py"))
make, run, sha = map(tools.get, ["make", "run", "sha"])


def app(i, b):
    return bytes([255, i]) + struct.pack(">H", len(b) + 2) + b


def meta(p):
    raw = run(
        "ffprobe",
        "-v",
        "error",
        "-select_streams",
        "v:0",
        "-show_entries",
        "frame=pts,duration,width,height",
        "-of",
        "json",
        p,
    )
    return json.loads(raw)["frames"]


with tempfile.TemporaryDirectory() as td:
    d = Path(td)
    pw = secrets.token_hex(24)
    (d / "plain").write_bytes(os.urandom(70071))
    arc = d / "test.apate"
    call("create", "--out", arc, d / "plain", key=pw)
    for ext in ["jpg", "gif", "mov", "mkv", "mp4"]:
        base = d / ("public." + ext)
        out = d / ("wrapped." + ext)
        if ext in ["mov", "mkv", "mp4"]:
            run(
                "ffmpeg",
                "-v",
                "error",
                "-f",
                "lavfi",
                "-i",
                "testsrc2=s=160x96:r=10",
                "-f",
                "lavfi",
                "-i",
                "sine=frequency=315",
                "-t",
                "2",
                "-map",
                "0:v",
                "-map",
                "1:a",
                "-map",
                "1:a",
                "-c:v",
                "libx264",
                "-g",
                "4",
                "-c:a",
                "aac",
                base,
            )
        else:
            make(base, 1)
        if ext == "jpg":
            profile = Path(
                "/System/Library/ColorSync/Profiles/sRGB Profile.icc"
            ).read_bytes()
            exif = b"Exif\0\0II*\0\x08\0\0\0\1\0" + struct.pack(
                "<HHIHHI", 274, 3, 1, 6, 0, 0
            )
            data = base.read_bytes()
            base.write_bytes(
                data[:2]
                + app(225, exif)
                + app(226, b"ICC_PROFILE\0\1\1" + profile)
                + data[2:]
            )
        before = sha(base)
        call("lf-wrap", arc, base, out, key=pw)
        assert before == sha(base) and tools["decode"](base) == tools["decode"](out)
        new = d / (ext + ".apate")
        call("lf-extract", out, new, key=pw)
        assert sha(new) == sha(arc)
        if ext == "jpg":
            assert exif in out.read_bytes() and profile in out.read_bytes()
            assert run("djpeg", base) == run("djpeg", out)
            for p in [base, out]:
                run("sips", "-s", "format", "png", p, "--out", str(p) + ".png")
            assert tools["decode"](Path(str(base) + ".png")) == tools["decode"](
                Path(str(out) + ".png")
            )
        elif ext == "gif":
            assert len(meta(base)) == 5 and meta(base) == meta(out)
            assert b"NETSCAPE2.0" in base.read_bytes() and out.read_bytes().startswith(
                base.read_bytes()[:-1]
            )
        else:
            for offset in ["0", "0.8", "1.7"]:

                def seek(p):
                    return run(
                        "ffmpeg",
                        "-v",
                        "error",
                        "-ss",
                        offset,
                        "-i",
                        p,
                        "-map",
                        "0:v:0",
                        "-frames:v",
                        "1",
                        "-f",
                        "framemd5",
                        "-",
                    )

                a = seek(base)
                assert any(
                    line.startswith(b"0,") for line in a.splitlines()
                ) and a == seek(out)

            def audio(p):
                return run(
                    "ffmpeg",
                    "-v",
                    "error",
                    "-i",
                    p,
                    "-map",
                    "0:a",
                    "-f",
                    "framemd5",
                    "-",
                )

            assert audio(base) == audio(out)
        print(
            json.dumps(
                dict(
                    kind=ext, cover=before, output=sha(out), cli=sha(cli), status="PASS"
                )
            ),
            flush=True,
        )
