"""Exercise snapshot byte limits with real local synthetic data."""

import json
import os
import runpy
import secrets
import tempfile
import time
import resource
from pathlib import Path

if not __debug__:
    raise SystemExit("Assertions required")
v = Path(__file__).resolve().parent
lib = runpy.run_path(str(v / "lf-masks.py"))
sha, call = lib["digest"], lib["call"]
cli = Path(os.environ["C2_CLI"]).resolve()
call.__globals__["CLI"] = cli
helpers = runpy.run_path(str(v / "c2.py"))
make, decode = helpers["make"], helpers["decode"]
with tempfile.TemporaryDirectory() as t:
    d = Path(t)
    secret = secrets.token_hex(20)
    raw = d / "x"
    with raw.open("wb") as f:
        for _ in range(128):
            f.write(os.urandom(1 << 20))

    def create(path):
        call("create", "--out", path, raw, "--chunk-size", "1048576", key=secret)

    calibration = d / "calibration"
    create(calibration)
    cap = 128 << 20
    size = 2 * cap - calibration.stat().st_size
    calibration.unlink()
    with raw.open("r+b") as f:
        f.truncate(size + 1)
    above = d / "over.apate"
    create(above)
    assert above.stat().st_size == cap + 1
    with raw.open("r+b") as f:
        f.truncate(size)
    snapshot = d / "exact.apate"
    create(snapshot)
    assert snapshot.stat().st_size == cap
    before = sha(snapshot)
    original = sha(raw)
    over_sha = sha(above)
    for ext in ["gif", "jpg", "mkv", "pdf", "mov"]:
        cover = d / ("public." + ext)
        make(cover, 5)
        cover_sha = sha(cover)
        out = d / ("copy." + ext)
        if ext != "mov":
            call("lf-wrap", above, cover, out, key=secret, fail=True)
            assert not out.exists()
        started = time.monotonic()
        assert (
            call("lf-wrap", snapshot, cover, out, key=secret)["status"]
            == "VERIFIED_ALL"
        )
        wrapped = time.monotonic()
        assert decode(cover) == decode(out)
        recovered = d / ("back-" + ext)
        assert (
            call("lf-extract", out, recovered, key=secret)["status"] == "VERIFIED_ALL"
        )
        dest = d / ("dest-" + ext)
        call("export", recovered, "--out-dir", dest, key=secret)
        assert (
            sha(recovered) == before
            and sha(dest / "x") == original
            and sha(cover) == cover_sha
        )
        print(
            json.dumps(
                dict(
                    kind=ext,
                    cli=sha(cli),
                    cover=cover_sha,
                    snapshot=before,
                    source=original,
                    output=sha(out),
                    payload_bytes=cap,
                    over_limit_rejected=True if ext != "mov" else None,
                    public_match=True,
                    exact=True,
                    wrap_s=round(wrapped - started, 3),
                    peak_child_rss_platform_units=resource.getrusage(
                        resource.RUSAGE_CHILDREN
                    ).ru_maxrss,
                )
            ),
            flush=True,
        )
        out.unlink()
        recovered.unlink()
        (dest / "x").unlink()
    assert sha(raw) == original and sha(snapshot) == before and sha(above) == over_sha
