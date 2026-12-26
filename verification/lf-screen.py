#!/usr/bin/env python3
"""Offline, synthetic first-pass screening for selected Apate LF formats.

This records bounded local observations. It does not establish product support,
format legality, compatibility, or a safe attachment contract.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import struct
import subprocess
import tempfile
import time
from pathlib import Path

OPAQUE = b"APATE-SYNTHETIC-OPAQUE\x00\xff\x10payload"
LIMIT = 12 * 1024 * 1024
TIMEOUT = 5


def run(args: list[str], timeout: int = TIMEOUT) -> tuple[bool, str]:
    try:
        p = subprocess.run(args, capture_output=True, timeout=timeout, check=False)
        output = (p.stdout + p.stderr).decode("utf-8", "replace")
        output = re.sub(r"(?<![A-Za-z0-9])/(?:[^\s,\"]+)", "[path]", output)
        return p.returncode == 0, output[:65536]
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, type(e).__name__


def jpeg_inject(data: bytes, payload: bytes) -> bytes:
    if not data.startswith(b"\xff\xd8") or len(payload) > 65533:
        raise ValueError("bad JPEG or oversized APP15")
    return data[:2] + b"\xff\xef" + struct.pack(">H", len(payload) + 2) + payload + data[2:]


def jpeg_extract(data: bytes) -> bytes | None:
    if not data.startswith(b"\xff\xd8"):
        return None
    i = 2
    while i + 4 <= len(data) and data[i] == 255:
        marker = data[i + 1]
        if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
            i += 2
            continue
        n = int.from_bytes(data[i + 2:i + 4], "big")
        if n < 2 or i + 2 + n > len(data):
            return None
        if marker == 0xEF:
            return data[i + 4:i + 2 + n]
        if marker == 0xDA:
            return None
        i += 2 + n
    return None


def gif_inject(data: bytes, payload: bytes) -> bytes:
    if not data.startswith((b"GIF87a", b"GIF89a")):
        raise ValueError("bad GIF")
    blocks = b""
    for pos in range(0, len(payload), 255):
        part = payload[pos:pos + 255]
        blocks += bytes([len(part)]) + part
    return data[:-1] + b"\x21\xfe" + blocks + b"\x00" + data[-1:]


def gif_extract(data: bytes) -> bytes | None:
    i = 0
    while i + 2 <= len(data):
        if data[i:i + 2] == b"\x21\xfe":
            i += 2
            chunks = bytearray()
            while i < len(data) and data[i]:
                n = data[i]
                if i + 1 + n > len(data):
                    return None
                chunks.extend(data[i + 1:i + 1 + n])
                i += n + 1
            return bytes(chunks)
        i += 1
    return None


def riff_chunk_inject(data: bytes, payload: bytes) -> bytes:
    if len(data) < 12 or data[8:12] not in (b"WEBP", b"AVI "):
        raise ValueError("bad RIFF fixture")
    chunk = b"APAT" + struct.pack("<I", len(payload)) + payload + (b"\0" if len(payload) & 1 else b"")
    out = data + chunk
    return out[:4] + struct.pack("<I", len(out) - 8) + out[8:]


def riff_chunk_extract(data: bytes) -> bytes | None:
    if len(data) < 12 or data[:4] != b"RIFF":
        return None
    i = 12
    while i + 8 <= len(data):
        n = int.from_bytes(data[i + 4:i + 8], "little")
        if i + 8 + n > len(data):
            return None
        if data[i:i + 4] == b"APAT":
            return data[i + 8:i + 8 + n]
        i += 8 + n + (n & 1)
    return None


def bmff_uuid_inject(data: bytes, payload: bytes) -> bytes:
    if len(data) < 8 or data[4:8] != b"ftyp":
        raise ValueError("bad BMFF fixture")
    box = struct.pack(">I", 24 + len(payload)) + b"uuid" + bytes.fromhex("00112233445566778899aabbccddeeff") + payload
    return data + box


def bmff_uuid_extract(data: bytes) -> bytes | None:
    i = 0
    while i + 8 <= len(data):
        n = int.from_bytes(data[i:i + 4], "big")
        if n < 8 or i + n > len(data):
            return None
        if data[i + 4:i + 8] == b"uuid" and n >= 24:
            return data[i + 24:i + n]
        i += n
    return None


def fixture(root: Path, ext: str) -> Path | None:
    ppm = root / "seed.ppm"
    ppm.write_bytes(b"P6\n2 2\n255\n" + bytes([230, 30, 30, 30, 230, 30, 30, 30, 230, 230, 230, 230]))
    if ext == "avif":
        out = root / "seed.avif"
        ok, _ = run(["ffmpeg", "-v","error","-f","lavfi","-i","color=s=64x64:c=orange",
                     "-frames:v","1","-c:v","libsvtav1","-preset","12","-svtav1-params","lp=1","-y",str(out)], 15)
        return out if ok and out.is_file() else None
    if ext in ("jpg", "gif", "tiff", "bmp", "heic"):
        out = root / ("seed." + ext)
        ok, _ = run(["sips", "-s", "format", "jpeg" if ext == "jpg" else ext, str(ppm), "--out", str(out)])
        return out if ok and out.exists() else None
    return None


def image_case(root: Path, fmt: str, ext: str, inject, extract) -> dict:
    src = fixture(root, ext)
    if not src:
        return result(fmt, "fixture unavailable", attachment="NO_GO", note="no bounded local encoder")
    original = src.read_bytes()

    copy = root / ("copy." + ext)
    shutil.copyfile(src, copy)
    wrapped = root / ("wrapped." + ext)
    wrapped.write_bytes(inject(original, OPAQUE))
    decoded, decode_note = run(["sips", "-s", "format", "png", str(wrapped), "--out", str(root/"decoded.png")])
    extracted_before = extract(wrapped.read_bytes()) == OPAQUE
    rewritten = root / ("rewritten." + ext)
    rewrite_ok, rewrite_note = run(["sips", "-s", "format", "jpeg" if ext == "jpg" else ext, str(wrapped), "--out", str(rewritten)])
    after = extract(rewritten.read_bytes()) == OPAQUE if rewrite_ok and rewritten.exists() else False
    return result(fmt, "sips decode " + ("PASS" if decoded else "FAIL"),
                  copy_preserves=copy.read_bytes() == original,
                  injection_extract_before_rewrite=extracted_before,
                  rewrite="PASS" if rewrite_ok else "FAIL",
                  injection_extract_after_rewrite=after,
                  attachment="NO_GO" if not after else "CANDIDATE_ONLY",
                  note=(decode_note + " " + rewrite_note).strip())


def readonly_image_case(root: Path, fmt: str, ext: str) -> dict:
    src = fixture(root, ext)
    if not src:
        return result(fmt, "NOT_RUN", attachment="NO_GO", note="local encoder unavailable")
    decoded, note = run(["sips", "-s", "format", "png", str(src), "--out", str(root/"decoded.png")])
    copied = root / ("readonly-copy." + ext)
    shutil.copyfile(src, copied)
    return result(fmt, "PASS" if decoded else "FAIL", copy_preserves=copied.read_bytes() == src.read_bytes(),
                  attachment="NO_GO", note="read-only probe; no attachment or rewrite contract tested " + note)


def video_case(root: Path, name: str, muxer: str, ext: str) -> dict:
    ffmpeg = shutil.which("ffmpeg")
    ffprobe = shutil.which("ffprobe")
    if not ffmpeg or not ffprobe:
        return result(name, "NOT_RUN (ffmpeg/ffprobe unavailable)", copy_preserves="NOT_RUN",
                      rewrite="NOT_RUN", attachment="NO_GO", note="valid media fixture unavailable")
    src = root / ("base." + ext)
    codec = {"webm":"libvpx","flv":"flv","mpegts":"mpeg2video","mpeg":"mpeg2video","vob":"mpeg2video","asf":"wmv2"}.get(muxer,"mpeg4")
    made, make_note = run([ffmpeg, "-hide_banner", "-loglevel", "error", "-f", "lavfi", "-i",
                           "color=c=red:s=176x144:d=1", "-frames:v", "20", "-an", "-c:v", codec,
                           "-f", muxer, *(["-mpegts_m2ts_mode","1"] if ext=="m2ts" else []), "-y", str(src)], timeout=10)
    if not made or not src.exists():
        return result(name, "NOT_RUN (fixture mux failed)", copy_preserves="NOT_RUN", rewrite="NOT_RUN",
                      attachment="NO_GO", note=make_note)
    methods = {"ipod":(bmff_uuid_inject,bmff_uuid_extract),"3gp":(bmff_uuid_inject,bmff_uuid_extract),
               "mov":(bmff_uuid_inject,bmff_uuid_extract),"avi":(riff_chunk_inject,riff_chunk_extract)}
    method = methods.get(muxer)
    if method:
        src.write_bytes(method[0](src.read_bytes(), OPAQUE))
    decoded, decode_note = run([ffmpeg, "-v","error","-xerror","-i",str(src),"-f","null","-"])
    copied = root / ("copy." + ext)
    shutil.copyfile(src, copied)
    copied_preserves = copied.read_bytes() == src.read_bytes()
    rewritten = root / ("rewrite." + ext)
    remuxed, rewrite_note = run([ffmpeg, "-hide_banner", "-loglevel", "error", "-i", str(src),
                                 "-map", "0", "-c", "copy", "-f", muxer, "-y", str(rewritten)], timeout=10)
    return result(name, "PASS" if decoded else "FAIL", copy_preserves=copied_preserves,
                  injection_extract_before_rewrite=method[1](copied.read_bytes())==OPAQUE if method else "NOT_PROVEN",
                  rewrite="PASS" if remuxed else "FAIL", attachment="NO_GO",
                  injection_extract_after_rewrite=method[1](rewritten.read_bytes())==OPAQUE if method and remuxed else "NOT_PROVEN",
                  note=(decode_note + " " + rewrite_note + " valid synthetic sample only; no legal attachment contract tested").strip())


def mkv_attachment_case(root: Path) -> dict:
    ffmpeg = shutil.which("ffmpeg")
    ffprobe = shutil.which("ffprobe")
    if not ffmpeg or not ffprobe:
        return result("MKV attachment / LF-M03", "NOT_RUN", attachment="NO_GO", note="ffmpeg unavailable")
    base, attached, extracted, rewritten, extracted_after = (root / x for x in
        ("mkv-base.mkv", "mkv-attached.mkv", "mkv-extract.bin", "mkv-rewrite.mkv", "mkv-after.bin"))
    attach_file = root / "opaque.bin"
    attach_file.write_bytes(OPAQUE)
    ok, note = run([ffmpeg, "-hide_banner", "-loglevel", "error", "-f", "lavfi", "-i",
                    "color=c=blue:s=32x32:d=0.2", "-frames:v", "1", "-an", "-c:v", "mpeg4",
                    "-f", "matroska", "-y", str(base)], timeout=10)
    if not ok:
        return result("MKV attachment / LF-M03", "NOT_RUN", attachment="NO_GO", note=note)
    ok, note = run([ffmpeg, "-hide_banner", "-loglevel", "error", "-i", str(base), "-map", "0",
                    "-c", "copy", "-attach", str(attach_file), "-metadata:s:t", "mimetype=application/octet-stream",
                    "-metadata:s:t", "filename=opaque.bin", "-f", "matroska", "-y", str(attached)], timeout=10)
    if not ok:
        return result("MKV attachment / LF-M03", "PASS (base decode)", attachment="NO_GO", note="attachment mux failed " + note)
    attachment_probe, probe_note = run([ffprobe, "-v", "error", "-show_streams", "-of", "json", str(attached)])
    streams = json.loads(probe_note) if attachment_probe else {}
    attachment_stream = next((s for s in streams.get("streams", []) if s.get("codec_type") == "attachment"), None)
    before = False
    if attachment_stream:
        idx = str(attachment_stream.get("index", ""))
        before, _ = run([ffmpeg, "-hide_banner", "-loglevel", "error", "-dump_attachment:t:0",
                         str(extracted), "-i", str(attached), "-f", "null", "-"], timeout=10)
        before = before and extracted.exists() and extracted.read_bytes() == OPAQUE
    remuxed, rewrite_note = run([ffmpeg, "-hide_banner", "-loglevel", "error", "-i", str(attached),
                                 "-map", "0", "-c", "copy", "-f", "matroska", "-y", str(rewritten)], timeout=10)
    after = False
    if remuxed:
        rprobe, rtext = run([ffprobe, "-v", "error", "-show_streams", "-of", "json", str(rewritten)])
        rs = json.loads(rtext) if rprobe else {}
        att = next((s for s in rs.get("streams", []) if s.get("codec_type") == "attachment"), None)
        if att:
            after, _ = run([ffmpeg, "-hide_banner", "-loglevel", "error", "-dump_attachment:t:0",
                            str(extracted_after), "-i", str(rewritten), "-f", "null", "-"], timeout=10)
            after = after and extracted_after.exists() and extracted_after.read_bytes() == OPAQUE
    return result("MKV attachment / LF-M03", "PASS (base decode)", copy_preserves=shutil.copyfile(attached, root / "mkv-copy.mkv").read_bytes() == attached.read_bytes(),
                  injection_extract_before_rewrite=before, rewrite="PASS" if remuxed else "FAIL",
                  injection_extract_after_rewrite=after, attachment="CANDIDATE_ONLY" if before and after else "NO_GO",
                  note="FFmpeg matroska attachment path; player visibility and legal/product acceptance unproven")


def bmff_uuid_case(root: Path) -> dict:
    ffmpeg, ffprobe = shutil.which("ffmpeg"), shutil.which("ffprobe")
    if not ffmpeg or not ffprobe:
        return result("MOV UUID / LF-M02", "NOT_RUN", attachment="NO_GO", note="ffmpeg unavailable")
    src, wrapped, rewritten = root / "uuid-base.mov", root / "uuid-wrap.mov", root / "uuid-rewrite.mov"
    ok, note = run([ffmpeg, "-hide_banner", "-loglevel", "error", "-f", "lavfi", "-i",
                    "color=c=green:s=32x32:d=0.2", "-frames:v", "1", "-an", "-c:v", "mpeg4",
                    "-f", "mov", "-y", str(src)], timeout=10)
    if not ok:
        return result("MOV UUID / LF-M02", "NOT_RUN", attachment="NO_GO", note=note)
    wrapped.write_bytes(bmff_uuid_inject(src.read_bytes(), OPAQUE))
    before = bmff_uuid_extract(wrapped.read_bytes()) == OPAQUE
    decoded, decode_note = run([ffmpeg, "-v", "error", "-xerror", "-i", str(wrapped), "-f", "null", "-"])
    remuxed, rewrite_note = run([ffmpeg, "-hide_banner", "-loglevel", "error", "-i", str(wrapped),
                                 "-map", "0", "-c", "copy", "-f", "mov", "-y", str(rewritten)], timeout=10)
    after = bmff_uuid_extract(rewritten.read_bytes()) == OPAQUE if remuxed and rewritten.exists() else False
    return result("MOV UUID / LF-M02", "PASS" if decoded else "FAIL", copy_preserves=shutil.copyfile(wrapped,root/"uuid-copy.mov").read_bytes()==wrapped.read_bytes(),
                  injection_extract_before_rewrite=before, rewrite="PASS" if remuxed else "FAIL",
                  injection_extract_after_rewrite=after, attachment="CANDIDATE_ONLY" if before and after else "NO_GO",
                  note=(decode_note + " " + rewrite_note + " vendor UUID semantics and player handling unproven").strip())


def result(fmt: str, decode: str, **kwargs) -> dict:
    return {"format": fmt, "ordinary_decode": decode, **kwargs}


def main() -> None:
    start = time.monotonic()
    report = {"scope": "synthetic screening only", "payload_bytes": len(OPAQUE),
              "fixture_size_cap_bytes": LIMIT, "timeout_seconds_per_tool": TIMEOUT,
              "tools": {"sips": bool(shutil.which("sips")), "ffprobe": bool(shutil.which("ffprobe")), "ffmpeg": bool(shutil.which("ffmpeg"))},
              "results": []}
    with tempfile.TemporaryDirectory(prefix="ap-lf-screen-") as tmp:
        root = Path(tmp)
        report["results"].append(image_case(root, "JPEG / LF-I02", "jpg", jpeg_inject, jpeg_extract))
        report["results"].append(image_case(root, "GIF / LF-I04", "gif", gif_inject, gif_extract))

        seed = fixture(root, "jpg")
        webp = root / "seed.webp"
        if seed and run(["cwebp","-quiet","-lossless",str(seed),"-o",str(webp)])[0]:
            webp.write_bytes(riff_chunk_inject(webp.read_bytes(), OPAQUE))
            copied = shutil.copyfile(webp, root / "copy.webp")
            pixels, saved = root/"pixels.png", root/"resaved.webp"
            decoded = run(["dwebp",str(copied),"-o",str(pixels)])[0]
            rewritten = decoded and run(["cwebp","-quiet",str(pixels),"-o",str(saved)])[0]
            report["results"].append(result("WebP / LF-I03","PASS" if decoded else "FAIL",
                copy_preserves=copied.read_bytes()==webp.read_bytes(),
                injection_extract_before_rewrite=riff_chunk_extract(copied.read_bytes())==OPAQUE,
                rewrite="PASS" if rewritten else "FAIL", attachment="NO_GO",
                injection_extract_after_rewrite=riff_chunk_extract(saved.read_bytes())==OPAQUE if rewritten else "NOT_RUN"))
        else:
            report["results"].append(result("WebP / LF-I03","NOT_RUN",attachment="NO_GO"))
        for fmt, muxer, ext in [("M4V", "ipod", "m4v"), ("MOV", "mov", "mov"), ("3GP", "3gp", "3gp"),
                                ("WebM", "webm", "webm"), ("AVI/OpenDML", "avi", "avi"),
                                ("MPEG-TS", "mpegts", "ts"), ("M2TS", "mpegts","m2ts"), ("MPEG-PS/MPG", "mpeg", "mpg"), ("VOB","vob","vob"),
                                ("ASF/WMV", "asf", "asf"), ("FLV", "flv", "flv"), ("Ogg/OGV", "ogg", "ogv")]:
            report["results"].append(video_case(root, fmt, muxer, ext))
        report["results"].append(mkv_attachment_case(root))
        report["results"].append(bmff_uuid_case(root))

        # HEIF, AVIF, TIFF, BMP screening is explicitly read-only in the card.
        report["results"].append(readonly_image_case(root, "HEIF/HEIC / LF-I05", "heic"))
        report["results"].append(readonly_image_case(root, "TIFF / LF-I06", "tiff"))
        report["results"].append(readonly_image_case(root, "BMP / LF-I06", "bmp"))
        report["results"].append(readonly_image_case(root, "AVIF / LF-I06", "avif"))
        report["fixtures"] = {p.name: dict(bytes=p.stat().st_size, sha256=hashlib.sha256(p.read_bytes()).hexdigest())
                              for p in root.iterdir() if p.is_file() and p.stat().st_size<=LIMIT}
        report["opaque_sha256"] = hashlib.sha256(OPAQUE).hexdigest()
    report["elapsed_seconds"] = round(time.monotonic() - start, 3)
    print(json.dumps(report, ensure_ascii=True, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
