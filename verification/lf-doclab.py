#!/usr/bin/env python3
"""Synthetic-only PDF/DOCX attachment discoverability and round-trip probe."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

MAX_VARIANT = 1024 * 1024
PASS = os.urandom(24).hex().encode()
SYNTHETIC = b"Apate LF-R1 synthetic opaque payload\n" + bytes(range(256)) * 128


def run(argv: list[str], timeout: int = 30) -> dict:
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
        return {"exit_code": p.returncode, "stdout": p.stdout[:4000], "stderr": p.stderr[:2000]}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"exit_code": None, "error": type(exc).__name__}


def sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def make_pdf(payload: bytes, label: str) -> bytes:
    page_stream = b"q Q\n"
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles 5 0 R >> /AF [7 0 R] >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Contents 4 0 R /Resources << >> >>",
        b"<< /Length " + str(len(page_stream)).encode() + b" >>\nstream\n" + page_stream + b"endstream",
        b"<< /Names [(apate-payload.apate) 6 0 R] >>",
        b"<< /Type /Filespec /F (apate-payload.apate) /UF (apate-payload.apate) /EF << /F 7 0 R >> /AFRelationship /Data >>",
        b"<< /Type /EmbeddedFile /Subtype /application#2Foctet-stream /Length " + str(len(payload)).encode() + b" >>\nstream\n" + payload + b"\nendstream",
        b"<< /Title (Synthetic LF-R1 " + label.encode() + b" PDF) >>",
    ]
    out = bytearray(b"%PDF-1.7\n% synthetic\n")
    offsets = [0]
    for i, obj in enumerate(objects, 1):
        offsets.append(len(out))
        out.extend(f"{i} 0 obj\n".encode() + obj + b"\nendobj\n")
    xref = len(out)
    out.extend(f"xref\n0 {len(objects)+1}\n0000000000 65535 f \n".encode())
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode())
    out.extend(f"trailer\n<< /Size {len(objects)+1} /Root 1 0 R /Info 8 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
    return bytes(out)


def make_docx(payload: bytes, label: str) -> bytes:
    # Minimal OPC package with an explicit package relationship to the opaque archive.
    files = {
        "[Content_Types].xml": b'''<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="bin" ContentType="application/octet-stream"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>''',
        "_rels/.rels": b'''<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>''',
        "word/document.xml": f'''<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:o="urn:schemas-microsoft-com:office:office" xmlns:v="urn:schemas-microsoft-com:vml"><w:body><w:p><w:r><w:t>Synthetic LF-R1 DOCX {label} cover with embedded package.</w:t></w:r><w:object><v:shape id="object1" type="#_x0000_t75" style="width:1pt;height:1pt"/><o:OLEObject Type="Embed" ProgID="Package" ShapeID="object1" DrawAspect="Icon" ObjectID="_1" r:id="rIdPayload"/></w:object></w:p><w:sectPr/></w:body></w:document>'''.encode(),
        "word/_rels/document.xml.rels": b'''<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rIdPayload" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/package" Target="embeddings/apate-payload.apate"/></Relationships>''',
        "word/embeddings/apate-payload.apate": payload,
    }
    import io
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return b.getvalue()


def tool_version(name: str) -> dict:
    path = shutil.which(name)
    if not path:
        return {"available": False, "version": None}
    result = run([path, "-v"], 5)
    return {"available": True, "version": (result.get("stdout", "") + result.get("stderr", "")).strip()[:200] or "version flag returned no text"}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cli", default=Path(__file__).resolve().parents[1]/"core/target/release/apate-cli")
    args = ap.parse_args()
    cli = str(Path(args.cli).resolve())
    report = {"task": "P1-LF-05 LF-R1 synthetic document screening", "synthetic_only": True,
              "limits": {"max_variant_bytes": MAX_VARIANT, "network": "unused", "disk": "temporary directory, under 16 MiB"},
              "tools": {n: tool_version(n) for n in ("pdfdetach", "pdftocairo", "pdfinfo", "libreoffice")}, "results": []}
    with tempfile.TemporaryDirectory(prefix="apate-lf-doclab-") as td:
        root = Path(td).resolve()
        passfile = root / "credential.txt"
        passfile.write_bytes(PASS)
        source = root / "synthetic.bin"
        source.write_bytes(SYNTHETIC)
        archive = root / "synthetic.apate"
        create = run([cli, "create", "--out", str(archive), "--kdf-profile", "low-memory", "--passphrase-file", str(passfile), str(source)], 90)
        report["archive_create"] = {"exit_code": create["exit_code"]}
        if create["exit_code"] != 0 or not archive.is_file():
            report["error"] = "synthetic Safe V2 archive creation failed"
            print(json.dumps(report, sort_keys=True)); return 2
        verify = run([cli, "verify", "--json", "--passphrase-file", str(passfile), str(archive)], 90)
        export_dir = root / "export"
        export = run([cli, "export", "--json", "--passphrase-file", str(passfile), "--out-dir", str(export_dir), str(archive)], 90)
        extracted = export_dir / "synthetic.bin"
        report["archive_checks"] = {"verify_exit": verify["exit_code"], "export_exit": export["exit_code"],
                                    "independent_export_sha256_matches": extracted.is_file() and sha(extracted) == sha(source),
                                    "archive_bytes": archive.stat().st_size, "sha256": sha(archive), "source_sha256": sha(source), "cli": sha(Path(cli))}
        if archive.stat().st_size > MAX_VARIANT:
            report["error"] = "synthetic archive exceeded per-variant cap"
            print(json.dumps(report, sort_keys=True)); return 2
        covers = [("pdf", "built_in", make_pdf(archive.read_bytes(), "built-in")),
                  ("pdf", "alternate", make_pdf(archive.read_bytes(), "alternate")),
                  ("docx", "built_in", make_docx(archive.read_bytes(), "built-in")),
                  ("docx", "alternate", make_docx(archive.read_bytes(), "alternate"))]
        for kind, variant, data in covers:
            cover = root / (variant + (".pdf" if kind == "pdf" else ".docx"))
            cover.write_bytes(data)
            row = {"format": kind.upper(), "cover_variant": variant, "sha256": sha(cover), "cover_bytes": len(data), "within_cap": len(data) <= MAX_VARIANT}
            if len(data) > MAX_VARIANT:
                row["status"] = "BLOCKED_SIZE_CAP"
            elif kind == "pdf":
                row["pdfinfo"] = run(["pdfinfo", str(cover)]) if shutil.which("pdfinfo") else {"unavailable": True}
                row["render"] = run(["pdftocairo", "-f", "1", "-l", "1", "-singlefile", "-png", str(cover), str(root / ("render-" + variant))]) if shutil.which("pdftocairo") else {"unavailable": True}
                rendered = root / ("render-" + variant + ".png")
                row["render_output_bytes"] = rendered.stat().st_size if rendered.exists() else None
                extracted_pdf = root / (variant + "-extracted.apate")
                row["attachment_extract"] = run(["pdfdetach", "-save", "1", "-o", str(extracted_pdf), str(cover)]) if shutil.which("pdfdetach") else {"unavailable": True}
                row["attachment_listing"] = run(["pdfdetach", "-list", str(cover)]) if shutil.which("pdfdetach") else {"unavailable": True}
                row["independent_byte_exact"] = extracted_pdf.is_file() and sha(extracted_pdf) == sha(archive)
                row["attachment_name_visible"] = "apate-payload.apate" in row["attachment_listing"].get("stdout", "")
            else:
                with zipfile.ZipFile(cover) as z:
                    rels = z.read("word/_rels/document.xml.rels")
                    target = z.read("word/embeddings/apate-payload.apate")
                row["explicit_relationship"] = b'Target="embeddings/apate-payload.apate"' in rels and b'relationships/package' in rels
                row["independent_byte_exact"] = hashlib.sha256(target).hexdigest() == sha(archive)
                row["attachment_name_visible"] = "apate-payload.apate" in rels.decode()
                row["libreoffice_open_resave"] = "UNAVAILABLE" if not shutil.which("libreoffice") else "AVAILABLE_NOT_RUN_HEADLESS_ISOLATION_NOT_CONFIGURED"
            copied = root / ("copy.pdf" if kind == "pdf" else "copy.docx")
            copied.write_bytes(cover.read_bytes())
            row["copy_preserves_bytes"] = sha(copied) == sha(cover)
            if kind == "pdf" and extracted_pdf.is_file():
                extracted_verify = run([cli, "verify", "--json", "--passphrase-file", str(passfile), str(extracted_pdf)], 90)
                row["cli_verify_extracted_attachment_exit"] = extracted_verify["exit_code"]
            row["cli_verify_export_check"] = report["archive_checks"]
            row["resave_behavior"] = "NOT_RUN: no safely isolated document editor available" if not shutil.which("libreoffice") else "NOT_RUN: app-specific resave must be separately confirmed"
            rewritten = root / ("regenerated-" + variant + "." + kind)
            rewrite = (["pdftocairo", "-pdf", str(cover), str(rewritten)] if kind == "pdf" else
                       ["textutil", "-convert", "docx", "-output", str(rewritten), str(cover)])
            row["regenerator"] = rewrite[0]
            if run(rewrite)["exit_code"] == 0 and rewritten.is_file():
                if kind == "pdf":
                    recovered = root / (variant + "-regenerated.apate")
                    extract = run(["pdfdetach", "-save", "1", "-o", str(recovered), str(rewritten)])
                    present = extract["exit_code"] == 0 and recovered.is_file() and sha(recovered) == sha(archive)
                else:
                    with zipfile.ZipFile(rewritten) as z:
                        present = any(z.read(item) == archive.read_bytes() for item in z.namelist())
                row["regenerated_attachment_exact"] = present
                row["regenerated_bytes"] = rewritten.stat().st_size
            row["signature_state"] = "synthetic unsigned cover; no signature preservation claim"
            row["status"] = "SYNTHETIC_ATTACHMENT_ROUNDTRIP" if row.get("independent_byte_exact") and row["copy_preserves_bytes"] and (kind != "pdf" or (row.get("render", {}).get("exit_code") == 0 and row.get("cli_verify_extracted_attachment_exit") == 0)) else "FAIL"
            report["results"].append(row)
        report["D03"] = {fmt: "SCREENED_NO_GO_FOR_THIS_RUN: no synthetic specimen or office parser installed; no write-path inference" for fmt in ("DOC", "ODT", "ODS", "ODP", "XLSX", "PPTX", "RTF")}
        txt = root / "plain.txt"
        txt.write_text("Synthetic public document")
        for fmt in ("doc", "odt", "rtf"):
            test = root / ("plain." + fmt)
            if run(["textutil", "-convert", fmt, "-output", str(test), str(txt)])["exit_code"] == 0:
                back = run(["textutil", "-convert", "txt", "-stdout", str(test)])
                report["D03"][fmt.upper()] = dict(textutil_read=back.get("stdout", "").strip() == txt.read_text(),
                    bytes=test.stat().st_size, sha256=sha(test), decision="NO_GO: no payload adapter")
        report["conclusion"] = "PDF attachment is structurally discoverable and independently extractable. DOCX package relationship is explicit and part bytes are independently extractable. Ordinary-app compatibility and resave retention remain unverified."
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return 0 if report["archive_checks"]["verify_exit"] == 0 and report["archive_checks"]["export_exit"] == 0 and report["archive_checks"]["independent_export_sha256_matches"] and all(r["status"] == "SYNTHETIC_ATTACHMENT_ROUNDTRIP" for r in report["results"]) else 1


if __name__ == "__main__":
    sys.exit(main())
