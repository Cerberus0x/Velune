"""Inventory offline, resolved runtime artifacts. Report missing declarations explicitly."""

import os, json, hashlib, zipfile, io, re, subprocess
from pathlib import Path
from xml.etree import ElementTree as ET

root = Path(__file__).resolve().parents[1]
out = Path(os.environ["C3_NOTICES"])
cache = Path(os.environ["GRADLE_USER_HOME"]) / "caches/modules-2/files-2.1"
notes = out / "texts"
notes.mkdir(parents=True, exist_ok=True)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def retain(data):
    h = digest(data)
    (notes / (h + ".txt")).write_bytes(data)
    return h


def docs(zipdata, nested=False):
    texts = {}
    with zipfile.ZipFile(io.BytesIO(zipdata)) as z:
        for filename in z.namelist():
            if filename == "classes.jar" and not nested:
                texts.update(
                    {
                        "classes.jar/" + k: v
                        for k, v in docs(z.read(filename), True).items()
                    }
                )
            if re.search(
                r"(^|/)(LICENSE|NOTICE|COPYING|COPYRIGHT)([_.-].*)?$", filename, re.I
            ) and not filename.endswith("/"):
                b = z.read(filename)
                if b and b"\x00" not in b:
                    texts[filename] = retain(b)
    return texts


def pom(base):
    (f,) = base.glob("*/*.pom")
    tree = ET.parse(f)

    def field(node, k):
        return (node.findtext("{*}" + k) or "").strip()

    return digest(f.read_bytes()), [
        dict(name=field(x, "name"), url=field(x, "url"))
        for x in tree.findall(".//{*}licenses/{*}license")
    ]


rows = []
for x in json.loads(Path(os.environ["C3_ARTIFACTS"]).read_text()):
    base = cache / x["group"] / x["name"] / x["version"]
    h, licenses = pom(base)
    if not licenses:
        (file,) = base.glob("*/*.pom")
        parent = ET.parse(file).find("{*}parent")
        if parent is not None:
            parts = [
                parent.findtext("{*}" + k) for k in ("groupId", "artifactId", "version")
            ]
            if all(
                v and re.fullmatch("[A-Za-z0-9_.-]+", v) and v not in (".", "..")
                for v in parts
            ):
                origin = cache.joinpath(*parts)
                if list(origin.glob("*/*.pom")):
                    parent_digest, licenses = pom(origin)
                    x["inherited_from"] = ":".join(parts)
                    x["parent_pom_sha256"] = parent_digest
    (archive,) = [
        p
        for p in base.glob("*/*")
        if p.name == x["file"] and digest(p.read_bytes()) == x["sha256"]
    ]
    rows.append(
        dict(**x, pom_sha256=h, licenses=licenses, files=docs(archive.read_bytes()))
    )
rows.sort(key=lambda x: tuple(x[k] for k in ("scope", "group", "name", "version")))
(out / "android.json").write_text(json.dumps(rows, indent=2) + "\n")
rust = json.loads(
    subprocess.check_output(["python3", "-B", root / "verification/c2-licenses.py"])
)
meta = json.loads(
    subprocess.check_output(
        [
            "cargo",
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--offline",
            "--features",
            "lf-lab",
        ],
        cwd=root / "core",
    )
)
for item in rust:
    (pkg,) = [
        x
        for x in meta["packages"]
        if x["name"] == item["name"] and x["version"] == item["version"]
    ]
    for name, h in item["files"].items():
        if retain(Path(pkg["manifest_path"]).with_name(name).read_bytes()) != h:
            raise ValueError(name)
(out / "rust.json").write_text(json.dumps(rust, indent=2) + "\n")
lines = [
    "# 本地候选第三方依赖",
    "",
    "下列内容由锁文件和本机依赖元数据生成。原文按摘要存放于 texts，同一文件仅保留一份。未单列许可声明的组件需继续核对。",
    "",
    "## Rust",
    "",
]


def links(files):
    return (
        " · ".join(f"[{k}](texts/{h}.txt)" for k, h in files.items())
        or "未随包单列原文"
    )


for x in rust:
    lines.append(f"- {x['name']} {x['version']} · {x['license']} · {links(x['files'])}")
for group in sorted(set(x["scope"] for x in rows)):
    lines += ["", "## Android " + group, ""]
    for x in rows:
        if x["scope"] == group:
            lic = " / ".join(l["name"] for l in x["licenses"]) or "待核对"
            lines.append(
                f"- {x['group']} {x['name']} {x['version']} · {lic} · {links(x['files'])}"
            )
(out / "NOTICES.md").write_text("\n".join(lines) + "\n")
print(
    "Rust",
    len(rust),
    "Android",
    len(rows),
    "POM unresolved",
    sorted(set(x["name"] for x in rows if not x["licenses"])),
    "unique texts",
    len(list(notes.glob("*"))),
)
