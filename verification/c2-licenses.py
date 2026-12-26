"""Inventory exact locked packages, including build and target-specific dependencies."""

import subprocess
import json
import hashlib
import pathlib


def get(*args):
    return subprocess.check_output(
        args, cwd=pathlib.Path(__file__).resolve().parents[1] / "core"
    )


meta = json.loads(
    get(
        "cargo",
        "metadata",
        "--format-version",
        "1",
        "--locked",
        "--offline",
        "--features",
        "lf-lab",
    )
)
locked = {
    (x["name"], x["version"]): x["checksum"]
    for x in __import__("tomllib").loads(
        (pathlib.Path(__file__).resolve().parents[1] / "core/Cargo.lock").read_text()
    )["package"]
    if "checksum" in x
}
rows = []
for pkg in sorted(meta["packages"], key=lambda x: x["id"]):
    if not pkg["source"]:
        continue
    root = pathlib.Path(pkg["manifest_path"]).parent
    files = {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in root.iterdir()
        if p.is_file()
        and p.name.upper().startswith(("LICENSE", "NOTICE", "COPYING", "COPYRIGHT"))
    }
    rows.append(
        dict(
            name=pkg["name"],
            version=pkg["version"],
            license=pkg["license"],
            checksum=locked[pkg["name"], pkg["version"]],
            files=files,
        )
    )
print(json.dumps(rows, indent=2))
