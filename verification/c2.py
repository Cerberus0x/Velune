"""Local, synthetic, offline public representation and recovery tests."""

import json
import os
import sys
import secrets
import hashlib
import shutil
import subprocess as sp
import tempfile
from pathlib import Path

if not __debug__:
    raise SystemExit("Assertions required")

root = Path(__file__).resolve().parents[1]
cli = Path(os.environ["C2_CLI"]).resolve()


def sha(p):
    return hashlib.file_digest(p.open("rb"), "sha256").hexdigest()


def pdf(label):
    stream = f"0.2 0.3 0.6 rg 12 10 {100 + label} 120 re f\n".encode()
    obj = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 320 200] /Contents 4 0 R /Resources << >> >>",
        b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"endstream",
    ]
    out = b"%PDF-1.7\n"
    refs = b""
    for i, o in enumerate(obj, 1):
        refs += b"%010d 00000 n \n" % len(out)
        out += b"%d 0 obj\n" % i + o + b"\nendobj\n"
    return (
        out
        + b"xref\n0 5\n0000000000 65535 f \n"
        + refs
        + b"trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % len(out)
    )


def run(*a):
    return sp.run(
        a, stdin=sp.DEVNULL, capture_output=True, timeout=120, check=True
    ).stdout


def make(p, k):
    if p.suffix == ".pdf":
        p.write_bytes(pdf(k))
        return
    enc = {
        ".mp4": "libx264",
        ".mov": "libx264",
        ".mkv": "libx264",
        ".jpg": "mjpeg",
        ".png": "png",
        ".gif": "gif",
    }[p.suffix]
    run(
        "ffmpeg",
        "-v",
        "error",
        "-f",
        "lavfi",
        "-i",
        f"testsrc2=s={96 + k * 16}x64:r=5",
        "-frames:v",
        "1" if enc in ("png", "mjpeg") else "5",
        "-c:v",
        enc,
        p,
    )


def decode(p):
    if p.suffix == ".pdf":
        return run("pdftoppm", "-singlefile", "-r", "72", p)
    return run(
        "ffmpeg",
        "-v",
        "error",
        "-xerror",
        "-i",
        p,
        "-map",
        "0:v:0",
        "-f",
        "framemd5",
        "-",
    )


def test(d, size, items, k):
    pw = secrets.token_hex(22)

    def cmd(*args, key=pw, fail=False, mode="pw"):
        flags = (
            []
            if key == None
            else ["--passphrase-stdin"]
            if mode == "pw"
            else ["--recovery-key-env", "C2_TEST"]
        )
        proc = sp.run(
            [cli, *args, "--json", *flags],
            input=(key or "").encode() if mode == "pw" else b"",
            env=dict(os.environ, C2_TEST=key if mode == "rk" else ""),
            capture_output=True,
            timeout=200,
        )
        if fail:
            assert (
                proc.returncode > 0 and not proc.stdout and b'"ok":false' in proc.stderr
            ), (args[0], proc.returncode)
            return proc.returncode
        assert proc.returncode == 0, (args[0], proc.returncode, proc.stderr[-360:])
        return json.loads(proc.stdout)

    raw = d / "出生月.bin"
    raw.write_bytes(os.urandom(size))
    snap = d / "backup.apate"
    rk = cmd("create", "--out", snap, raw, "--with-recovery-key")["recovery_key"]
    saved = sha(snap)
    original = sha(raw)
    for ext in items:
        case = d / ext
        case.mkdir()
        cover = case / ("demo." + ext)
        out = case / ("copy." + ext)
        make(cover, k)
        before = sha(cover)
        print("checking", ext, file=sys.stderr, flush=True)
        assert cmd("lf-wrap", snap, cover, out)["status"] == "VERIFIED_ALL"
        assert cmd("lf-probe", out, key=None)["kind"] == (
            "jpeg" if ext == "jpg" else ext
        )
        image = decode(cover)
        assert image and decode(out) == image
        if ext in ["pdf", "mkv"]:
            att = case / "listed"
            if ext == "pdf":
                run("pdfdetach", "-save", "1", "-o", att, out)
            else:
                run(
                    "ffmpeg",
                    "-v",
                    "error",
                    "-dump_attachment:t:0",
                    att,
                    "-i",
                    out,
                    "-map",
                    "0:v",
                    "-f",
                    "null",
                    "-",
                )
            assert sha(att) == saved
        moved = case / "renamed.bin"
        shutil.copyfile(out, moved)
        new = case / "from.apate"
        assert (
            cmd("lf-extract", moved, new, key=rk, mode="rk")["status"] == "VERIFIED_ALL"
        )
        assert sha(new) == saved
        cmd("export", new, "--out-dir", case / "export")
        assert sha(case / "export" / raw.name) == original
        err = case / "failure"
        assert cmd("lf-extract", out, err, key=secrets.token_hex(14), fail=True)
        assert not err.exists()
        target = sha(out)
        cmd("lf-wrap", snap, cover, out, fail=True)
        assert sha(out) == target
        cmd("lf-wrap", snap, out, err, fail=True)
        assert not err.exists()
        with moved.open("r+b") as f:
            pos = moved.stat().st_size // 2
            f.seek(pos)
            v = f.read(1)
            f.seek(pos)
            f.write(bytes([v[0] ^ 1]))
        cmd("lf-extract", moved, err, fail=True)
        assert not err.exists()
        with moved.open("r+b") as f:
            f.truncate(moved.stat().st_size - 1)
        cmd("lf-extract", moved, err, fail=True)
        assert not err.exists()
        rewrite = case / ("rewritten." + ext)
        if ext == "pdf":
            run("pdftocairo", "-pdf", out, rewrite)
        else:
            run(
                "ffmpeg",
                "-v",
                "error",
                "-i",
                out,
                "-map",
                "0:v:0",
                *(["-c", "copy"] if ext in ["mp4", "mov", "mkv"] else []),
                rewrite,
            )
        assert decode(rewrite)
        rc = cmd("lf-extract", rewrite, err, fail=True)
        assert not err.exists()
        assert sha(snap) == saved and sha(cover) == before and sha(raw) == original
        cmd("verify", snap)
        print(
            json.dumps(
                dict(
                    kind=ext,
                    cover=before,
                    cli=sha(cli),
                    snapshot=saved,
                    wrapped=target,
                    plaintext=size,
                    rewrite_exit=rc,
                    public_match=True,
                    recovery=True,
                    case=k,
                )
            ),
            flush=True,
        )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as d:
        test(
            Path(d),
            int(sys.argv[1]),
            sys.argv[3:] or "jpg gif mov mkv pdf mp4 png".split(),
            int(sys.argv[2]),
        )
