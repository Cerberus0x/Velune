"""Offline smoke test, synthetic inputs only. No model, emulator, server or real file."""
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
from zipfile import ZipFile
import sys

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "core/target/release/apate-cli"
HTML = ROOT / "web-restorer/dist/2.0.0-rc.1/apate-offline-2.0.0-rc.1.html"
BROWSER = Path(__file__).with_name("local-recovery.cjs")


def require(ok, what):
    if not ok:
        raise RuntimeError(what)


def inventory(path):
    result = {}
    for p in path.rglob("*"):
        require(not p.is_symlink(), "Unexpected link")
        result[p.relative_to(path).as_posix()] = None if p.is_dir() else p.read_bytes()
    return result


def cli(tool, credential, arg, where, *args, error=False):
    # Never put the generated credential into argv, a report or a persistent file.
    env = {"HOME": str(where), "PATH": os.defpath, "APATE_SYNTHETIC": credential}
    result = subprocess.run(
        [tool, args[0], "--json", arg, "APATE_SYNTHETIC", *args[1:]],
        cwd=where, env=env, capture_output=True, timeout=60, check=False,
    )
    require((result.returncode > 0) if error else (result.returncode == 0), args[0])
    if not error:
        return json.loads(result.stdout)


def zip_inventory(path):
    with ZipFile(path) as z:
        require(z.testzip() is None, "ZIP CRC")
        data = {f.filename.rstrip("/"): None if f.is_dir() else z.read(f) for f in z.infolist()}
        require(len(data) == len(z.infolist()), "Aliased paths")
        return data


def check_reader(home, source, expected, mode, credential, browser):
    # Start a new process in an empty directory with one copy and one credential.
    with tempfile.TemporaryDirectory(dir=home) as temp:
        d = Path(temp)
        tool = d / "reader"
        archive = d / "renamed.apate"
        shutil.copy2(CLI, tool)
        archive.write_bytes(source)
        flag = "--recovery-key-env" if mode == "rk" else "--passphrase-env"

        def run(*args, error=False):
            return cli(tool, credential, flag, d, *args, archive, error=error)

        run("verify")
        rows = run("list", "--recursive")["items"]
        item = next(str(i["object_id"]) for i in rows if i["name"] == "range.bin")
        selected = {"Mixed": None, "Mixed/range.bin": expected["Mixed/range.bin"]}
        for name, extra, want in (("one", ["--item", item], selected), ("all", [], expected)):
            out = d / name
            run("export", "--dry-run", "--out-dir", out, *extra)
            require(not out.exists(), "Dry run created a target")
            run("export", "--out-dir", out, *extra)
            require(inventory(out) == want, "CLI paths or bytes")
            run("export", "--out-dir", out, *extra, error=True)
            require(inventory(out) == want, "Changed existing destination")
            shutil.rmtree(out)
        require(archive.read_bytes() == source, "Changed source")
        tool.unlink()

        if browser:
            page = d / "offline.html"
            shutil.copyfile(HTML, page)
            # The browser receives only the selected credential via stdin.
            subprocess.run(
                ["node", BROWSER, page, archive, mode], input=credential.encode(),
                cwd=d, check=True, timeout=70,
            )
            require(zip_inventory(d / "all.zip") == expected, "Web paths or bytes")
            require(zip_inventory(d / "one.zip") == {"Mixed/range.bin": selected["Mixed/range.bin"]},
                    "Web selection")
            require(archive.read_bytes() == source, "Changed browser input")
        print(mode, "CLI" + (" + offline browser" if browser else ""), "single + all PASS")


def main(browser):
    with tempfile.TemporaryDirectory() as f:
        d = Path(f).resolve()
        root = d / "Mixed"
        (root / "空目录").mkdir(parents=True)
        (root / "empty").touch()
        (root / "a.txt").write_bytes(b"plain")
        (root / "\ufeffa.txt").write_bytes(b"unicode")
        (root / "range.bin").write_bytes(bytes(range(251)) * 615)
        expected = inventory(d)
        pw = "合成 " + secrets.token_hex(16) + "  "
        made = cli(CLI, pw, "--passphrase-env", d, "create", "--with-recovery-key",
                   "--out", "test.apate", root)
        require(made["verification_status"] == "VERIFIED_ALL", "Creation readback")
        source = (d / "test.apate").read_bytes()
        (d / "test.apate").unlink()
        shutil.rmtree(root)
        for mode, key in [("pw", pw), ("rk", made["recovery_key"])]:
            check_reader(d, source, expected, mode, key, browser)
        print("Synthetic archive SHA-256", sha256(source).hexdigest())


if __name__ == "__main__":
    if sys.argv[1:] not in ([], ["--browser"]):
        raise SystemExit("usage: python3 verification/local-recovery.py [--browser]")
    main(bool(sys.argv[1:]))
