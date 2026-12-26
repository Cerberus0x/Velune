"""Known-credential interoperability test for generated fixtures ONLY.
Never imports product code, accepts a third-party archive or writes decrypted files.
Not a production reader, audit, or general path/manifest validator.
"""

import os
import tempfile
import hashlib
import hmac
import struct
import secrets
import json
import subprocess
from pathlib import Path
import nacl
from nacl.pwhash import argon2id
from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_decrypt as decrypt
from nacl.exceptions import CryptoError

if not __debug__:
    raise SystemExit("Assertions required")


def digest(b):
    return hashlib.sha256(b).digest()


def expand(k, s, info):
    prk = hmac.digest(s, k, "sha256")
    first = hmac.digest(prk, info + b"\1", "sha256")
    return first + hmac.digest(prk, first + info + b"\2", "sha256")[:16]


def check(a, pw, rk, expected):
    assert a[:14] == b"APATEV2\0\0\0\1\0\1\0" and a[15:32] == bytes(17)
    chunk, h, m, ml, p, pl, total = struct.unpack_from("<IIQQQQQ", a, 48)
    assert h == m == 236 + 80 * bool(rk) and h + ml == p and p + pl == total == len(a)
    assert digest(a[:96] + a[128:h]) == a[96:128] and a[14] == 1 + bool(rk)
    s = a[32:48]
    sl = a[128:236]
    mem, time, lanes = struct.unpack_from("<III", sl, 8)
    assert (mem, time, lanes) in [(65536, 3, 1), (19456, 2, 1)]
    raw = argon2id.kdf(32, pw, sl[20:36], opslimit=time, memlimit=mem * 1024)

    def unwrap(key, slot, domain):
        kek = expand(key, s, b"apate-v2/slot/" + domain + b"-wrap/v1")[:32]
        return decrypt(
            slot[-48:],
            b"apate-v2/aad/slot/v1" + a[:96] + slot[:-48],
            slot[-72:-48],
            kek,
        )

    dek = unwrap(raw, sl, b"passphrase")
    if rk:
        assert rk.startswith("APV2-") and len(rk) == 74
        val = 0
        for char in rk[5:].replace("-", ""):
            val = val * 32 + "0123456789ABCDEFGHJKMNPQRSTVWXYZ".index(char)
        r = val.to_bytes(35, "big")
        assert r[32:] == digest(b"apate-v2/recovery-key-checksum/v1" + r[:32])[:3]
        assert unwrap(r[:32], a[236:h], b"recovery") == dek
    manifest = decrypt(
        a[m + 24 : p],
        b"apate-v2/aad/manifest/v1" + a[96:128] + a[64:72],
        a[m : m + 24],
        expand(dek, s, b"apate-v2/subkey/manifest/v1")[:32],
    )
    assert manifest[:8] == b"APMF\1\0\0\0" and manifest[24:48] == a[72:96]
    pos = 48
    result = {}
    names = {0: ""}
    cursor = p
    for _ in range(struct.unpack_from("<I", manifest, 16)[0]):
        row = manifest[pos : pos + 104]
        oid, parent, kind, flags, n, t = struct.unpack_from("<QQBBHH", row)
        pos += 104
        name = names[parent] + manifest[pos : pos + n].decode()
        pos += n + t
        assert name not in result and oid not in names
        if kind == 1:
            names[oid] = name + "/"
            result[name] = None
            continue
        assert kind == 2
        size, at, length = struct.unpack_from("<QQQ", row, 24)
        assert cursor == at
        key = expand(dek, s, b"apate-v2/subkey/object/v1" + row[:8])
        plain = bytearray()
        for i in range(max(1, (size + chunk - 1) // chunk)):
            count = min(chunk, size - len(plain))
            last = len(plain) + count == size
            aad = (
                b"apate-v2/aad/chunk/v1"
                + a[:14]
                + a[48:52]
                + s
                + struct.pack("<QQBIQ", oid, i, last, count, size)
            )
            plain.extend(
                decrypt(
                    a[cursor : cursor + count + 16],
                    aad,
                    key[32:] + struct.pack("<Q", i),
                    key[:32],
                )
            )
            cursor += count + 16
        assert cursor == at + length and digest(plain) == row[72:104]
        result[name] = bytes(plain)
    assert pos == len(manifest) and cursor == total and result == expected


with tempfile.TemporaryDirectory() as td:
    root = Path(td)
    tree = root / "Mixed"
    (tree / "空目录").mkdir(parents=True)
    for i, n in enumerate([0, 1, 16383, 16384, 16385, 65535, 65536, 65537]):
        (tree / f"样本{i}").write_bytes(os.urandom(n))
    expected = {
        str(f.relative_to(root)): None if f.is_dir() else f.read_bytes()
        for f in root.rglob("*")
    }
    for kdf in ["standard", "low-memory"]:
        for slots in [1, 2]:
            pw = ("临时 " + secrets.token_hex(18) + " ").encode()
            arc = root / (kdf + str(slots))
            cli = os.environ["C2_CLI"]
            proc = subprocess.run(
                [
                    cli,
                    "create",
                    "--out",
                    arc,
                    tree,
                    "--passphrase-stdin",
                    "--json",
                    "--kdf-profile",
                    kdf,
                    "--chunk-size",
                    "16384" if slots == 1 else "65536",
                    *(["--with-recovery-key"] if slots == 2 else []),
                ],
                input=pw,
                capture_output=True,
                check=True,
            )
            rk = json.loads(proc.stdout).get("recovery_key")
            assert bool(rk) == (slots == 2)
            a = arc.read_bytes()
            check(a, pw, rk, expected)
            try:
                check(a[:-1] + bytes([a[-1] ^ 1]), pw, rk, expected)
            except CryptoError:
                pass
            else:
                raise AssertionError("changed fixture accepted")
            print(
                json.dumps(
                    dict(
                        implementation="PyNaCl " + nacl.__version__,
                        cli=digest(Path(cli).read_bytes()).hex(),
                        profile=kdf,
                        slots=slots,
                        entries=len(expected),
                        archive=digest(a).hex(),
                        verified=True,
                        modified_rejected=True,
                    )
                )
            )
