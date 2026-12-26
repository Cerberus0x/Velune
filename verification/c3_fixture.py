"""Self-contained synthetic Apate Safe V2 fixture generator."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import struct
from dataclasses import dataclass

from nacl.bindings import (
    crypto_aead_xchacha20poly1305_ietf_encrypt,
    crypto_pwhash_alg,
    crypto_pwhash_ALG_ARGON2ID13,
)

__all__ = ["generate"]

MAGIC = b"APATEV2\x00"
MANIFEST_MAGIC = b"APMF"
FORMAT_MAJOR = 0
FORMAT_MINOR = 1
CIPHER_SUITE_ID = 1
CHUNK_SIZE = 65_536
TAG_LEN = 16

FIXED_HEADER_LEN = 128
FIXED_HEADER_PREFIX_LEN = 96
PASS_SLOT_LEN = 108
RECOVERY_SLOT_LEN = 80
MANIFEST_HEADER_LEN = 48
MANIFEST_NONCE_LEN = 24
MANIFEST_ENTRY_FIXED_LEN = 104

SNAPSHOT_ID_LEN = 16
DEK_LEN = 32
MAX_PASSPHRASE_BYTES = 4_096

ENTRY_KIND_DIR = 1
ENTRY_KIND_FILE = 2

SLOT_PASS_WRAP_INFO = b"apate-v2/slot/passphrase-wrap/v1"
SLOT_RECOVERY_WRAP_INFO = b"apate-v2/slot/recovery-wrap/v1"
MANIFEST_SUBKEY_INFO = b"apate-v2/subkey/manifest/v1"
OBJECT_SUBKEY_INFO_PREFIX = b"apate-v2/subkey/object/v1"
RECOVERY_CHECKSUM_DOMAIN = b"apate-v2/recovery-key-checksum/v1"

SLOT_AAD_PREFIX = b"apate-v2/aad/slot/v1"
MANIFEST_AAD_PREFIX = b"apate-v2/aad/manifest/v1"
CHUNK_AAD_PREFIX = b"apate-v2/aad/chunk/v1"

RECOVERY_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def _random_nonzero(length: int) -> bytes:
    while True:
        value = secrets.token_bytes(length)
        if any(value):
            return value


def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    if not salt:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = bytearray()
    block = b""
    counter = 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes((counter,)), hashlib.sha256).digest()
        okm.extend(block)
        counter += 1
    return bytes(okm[:length])


def _format_recovery_code(recovery_key: bytes) -> str:
    checksum = hashlib.sha256(RECOVERY_CHECKSUM_DOMAIN + recovery_key).digest()[:3]
    raw = recovery_key + checksum
    value = int.from_bytes(raw, "big")
    encoded = "".join(
        RECOVERY_ALPHABET[(value >> shift) & 0x1F] for shift in range(275, -1, -5)
    )
    groups = [encoded[i : i + 4] for i in range(0, 56, 4)]
    return "APV2-" + "-".join(groups)


def _chunk_count(plain_len: int) -> int:
    if plain_len == 0:
        return 1
    return (plain_len - 1) // CHUNK_SIZE + 1


@dataclass(slots=True)
class _Entry:
    object_id: int
    parent_id: int
    kind: int
    name: str
    mime: str
    data: bytes | None = None
    plain_len: int = 0
    payload_offset: int = 0
    payload_encoded_len: int = 0
    content_sha256: bytes = b"\x00" * 32


def _entry_size(entry: _Entry) -> int:
    return (
        MANIFEST_ENTRY_FIXED_LEN
        + len(entry.name.encode("utf-8"))
        + len(entry.mime.encode("ascii"))
    )


def _build_fixture() -> tuple[list[_Entry], dict[str, bytes | None]]:
    chinese_bytes = ("你好，世界！这是 Apate Safe V2 的中文合成测试文件。\n").encode(
        "utf-8"
    )
    large_bytes = secrets.token_bytes(65_537)

    entries = [
        _Entry(1, 0, ENTRY_KIND_DIR, "Mixed", ""),
        _Entry(
            2,
            1,
            ENTRY_KIND_FILE,
            "empty.bin",
            "application/octet-stream",
            b"",
        ),
        _Entry(
            3,
            1,
            ENTRY_KIND_FILE,
            "中文.txt",
            "text/plain",
            chinese_bytes,
        ),
        _Entry(4, 1, ENTRY_KIND_DIR, "empty_dir", ""),
        _Entry(
            5,
            1,
            ENTRY_KIND_FILE,
            "cross_chunk.bin",
            "application/octet-stream",
            large_bytes,
        ),
    ]

    manifest: dict[str, bytes | None] = {
        "Mixed": None,
        "Mixed/empty.bin": b"",
        "Mixed/中文.txt": chinese_bytes,
        "Mixed/empty_dir": None,
        "Mixed/cross_chunk.bin": large_bytes,
    }

    return entries, manifest


def _encode_manifest(
    entries: list[_Entry],
    payload_region_offset: int,
    payload_region_len: int,
    archive_total_len: int,
) -> bytes:
    parts: list[bytes] = [
        struct.pack(
            "<4sHHqIIQQQ",
            MANIFEST_MAGIC,
            1,
            0,
            0,
            len(entries),
            0,
            payload_region_offset,
            payload_region_len,
            archive_total_len,
        )
    ]

    for entry in entries:
        name_bytes = entry.name.encode("utf-8")
        mime_bytes = entry.mime.encode("ascii")
        parts.append(
            struct.pack(
                "<QQBBHHHQQQQqq32s",
                entry.object_id,
                entry.parent_id,
                entry.kind,
                0,
                len(name_bytes),
                len(mime_bytes),
                0,
                entry.plain_len,
                entry.payload_offset,
                entry.payload_encoded_len,
                0,
                0,
                0,
                entry.content_sha256,
            )
        )
        parts.append(name_bytes)
        parts.append(mime_bytes)

    return b"".join(parts)


def _encrypt_object(
    entry: _Entry,
    dek: bytes,
    snapshot_id: bytes,
    fixed_prefix: bytes,
) -> bytes:
    if entry.kind != ENTRY_KIND_FILE:
        return b""
    if entry.data is None:
        raise RuntimeError("file entry has no data")

    object_okm = _hkdf_sha256(
        dek,
        snapshot_id,
        OBJECT_SUBKEY_INFO_PREFIX + struct.pack("<Q", entry.object_id),
        48,
    )
    object_key = object_okm[:32]
    nonce_prefix = object_okm[32:48]

    plain_len = entry.plain_len
    if plain_len == 0:
        chunk_specs = ((0, b"", True),)
    else:
        count = _chunk_count(plain_len)
        chunk_specs = tuple(
            (
                chunk_index,
                entry.data[chunk_index * CHUNK_SIZE : (chunk_index + 1) * CHUNK_SIZE],
                chunk_index + 1 == count,
            )
            for chunk_index in range(count)
        )

    parts: list[bytes] = []
    for chunk_index, chunk_plain, is_final in chunk_specs:
        chunk_nonce = nonce_prefix + struct.pack("<Q", chunk_index)
        chunk_aad = (
            CHUNK_AAD_PREFIX
            + fixed_prefix[0:8]
            + fixed_prefix[8:10]
            + fixed_prefix[10:12]
            + fixed_prefix[12:14]
            + fixed_prefix[48:52]
            + fixed_prefix[32:48]
            + struct.pack("<QQ", entry.object_id, chunk_index)
            + bytes([1 if is_final else 0])
            + struct.pack("<IQ", len(chunk_plain), plain_len)
        )
        if len(chunk_aad) != 84:
            raise RuntimeError("unexpected chunk AAD size")
        parts.append(
            crypto_aead_xchacha20poly1305_ietf_encrypt(
                chunk_plain,
                chunk_aad,
                chunk_nonce,
                object_key,
            )
        )

    encrypted = b"".join(parts)
    if len(encrypted) != entry.payload_encoded_len:
        raise RuntimeError("object ciphertext length mismatch")
    return encrypted


def generate(
    password: bytes,
    low: bool,
    recovery: bool,
) -> tuple[bytes, str | None, dict[str, bytes | None]]:
    if not isinstance(password, bytes):
        raise TypeError("password must be bytes")
    if len(password) == 0:
        raise ValueError("password must not be empty")
    if len(password) > MAX_PASSPHRASE_BYTES:
        raise ValueError("password exceeds MAX_PASSPHRASE_BYTES")

    entries, manifest = _build_fixture()

    zero_digest = b"\x00" * 32
    for entry in entries:
        if entry.kind == ENTRY_KIND_FILE:
            if entry.data is None:
                raise RuntimeError("file entry has no data")
            entry.plain_len = len(entry.data)
            entry.payload_encoded_len = (
                entry.plain_len + _chunk_count(entry.plain_len) * TAG_LEN
            )
            entry.content_sha256 = hashlib.sha256(entry.data).digest()
        else:
            entry.plain_len = 0
            entry.payload_offset = 0
            entry.payload_encoded_len = 0
            entry.content_sha256 = zero_digest

    manifest_plain_len = MANIFEST_HEADER_LEN + sum(
        _entry_size(entry) for entry in entries
    )
    manifest_ciphertext_len = manifest_plain_len + MANIFEST_NONCE_LEN + TAG_LEN

    slot_count = 2 if recovery else 1
    header_total_len = (
        FIXED_HEADER_LEN + PASS_SLOT_LEN + (RECOVERY_SLOT_LEN if recovery else 0)
    )
    if header_total_len != (316 if recovery else 236):
        raise RuntimeError("unexpected header total length")

    payload_region_offset = header_total_len + manifest_ciphertext_len
    cursor = payload_region_offset
    for entry in entries:
        if entry.kind == ENTRY_KIND_FILE:
            entry.payload_offset = cursor
            cursor += entry.payload_encoded_len

    payload_region_len = cursor - payload_region_offset
    archive_total_len = cursor

    snapshot_id = _random_nonzero(SNAPSHOT_ID_LEN)
    dek = _random_nonzero(DEK_LEN)

    fixed_prefix = struct.pack(
        "<8sHHHBBQQ16sIIQQQQQ",
        MAGIC,
        FORMAT_MAJOR,
        FORMAT_MINOR,
        CIPHER_SUITE_ID,
        slot_count,
        0,
        0,
        0,
        snapshot_id,
        CHUNK_SIZE,
        header_total_len,
        header_total_len,
        manifest_ciphertext_len,
        payload_region_offset,
        payload_region_len,
        archive_total_len,
    )
    if len(fixed_prefix) != FIXED_HEADER_PREFIX_LEN:
        raise RuntimeError("unexpected fixed header prefix length")

    if low:
        profile_id, m_cost_kib, t_cost, p_cost = 2, 19_456, 2, 1
    else:
        profile_id, m_cost_kib, t_cost, p_cost = 1, 65_536, 3, 1

    kdf_salt = _random_nonzero(16)
    wrap_nonce = _random_nonzero(24)

    argon_raw_key = crypto_pwhash_alg(
        32,
        password,
        kdf_salt,
        t_cost,
        m_cost_kib * 1024,
        crypto_pwhash_ALG_ARGON2ID13,
    )
    if len(argon_raw_key) != 32:
        raise RuntimeError("unexpected Argon2id output length")

    kek_pass = _hkdf_sha256(
        argon_raw_key,
        snapshot_id,
        SLOT_PASS_WRAP_INFO,
        32,
    )

    pass_slot_prefix = struct.pack(
        "<BBHBBHIII16s24s",
        1,
        0,
        PASS_SLOT_LEN,
        1,
        profile_id,
        0,
        m_cost_kib,
        t_cost,
        p_cost,
        kdf_salt,
        wrap_nonce,
    )
    pass_slot_aad = SLOT_AAD_PREFIX + fixed_prefix + pass_slot_prefix
    wrapped_dek_pass = crypto_aead_xchacha20poly1305_ietf_encrypt(
        dek,
        pass_slot_aad,
        wrap_nonce,
        kek_pass,
    )
    if len(pass_slot_prefix) != 60 or len(wrapped_dek_pass) != 48:
        raise RuntimeError("unexpected passphrase slot size")

    slots = bytearray(pass_slot_prefix + wrapped_dek_pass)

    recovery_code: str | None = None
    if recovery:
        recovery_key = _random_nonzero(32)
        recovery_nonce = _random_nonzero(24)
        kek_recovery = _hkdf_sha256(
            recovery_key,
            snapshot_id,
            SLOT_RECOVERY_WRAP_INFO,
            32,
        )
        recovery_slot_prefix = struct.pack(
            "<BBHB3s24s",
            2,
            1,
            RECOVERY_SLOT_LEN,
            2,
            b"\x00\x00\x00",
            recovery_nonce,
        )
        recovery_slot_aad = SLOT_AAD_PREFIX + fixed_prefix + recovery_slot_prefix
        wrapped_dek_recovery = crypto_aead_xchacha20poly1305_ietf_encrypt(
            dek,
            recovery_slot_aad,
            recovery_nonce,
            kek_recovery,
        )
        if len(recovery_slot_prefix) != 32 or len(wrapped_dek_recovery) != 48:
            raise RuntimeError("unexpected recovery slot size")

        slots.extend(recovery_slot_prefix)
        slots.extend(wrapped_dek_recovery)
        recovery_code = _format_recovery_code(recovery_key)

    slots_bytes = bytes(slots)
    if len(slots_bytes) != header_total_len - FIXED_HEADER_LEN:
        raise RuntimeError("unexpected key slots area size")

    header_sha256 = hashlib.sha256(fixed_prefix + slots_bytes).digest()
    header_bytes = fixed_prefix + header_sha256
    if len(header_bytes) != FIXED_HEADER_LEN:
        raise RuntimeError("unexpected header size")

    manifest_plain = _encode_manifest(
        entries,
        payload_region_offset,
        payload_region_len,
        archive_total_len,
    )
    if len(manifest_plain) != manifest_plain_len:
        raise RuntimeError("manifest length mismatch")

    manifest_key = _hkdf_sha256(
        dek,
        snapshot_id,
        MANIFEST_SUBKEY_INFO,
        32,
    )
    manifest_nonce = _random_nonzero(MANIFEST_NONCE_LEN)
    manifest_aad = (
        MANIFEST_AAD_PREFIX + header_sha256 + struct.pack("<Q", manifest_ciphertext_len)
    )
    manifest_sealed = crypto_aead_xchacha20poly1305_ietf_encrypt(
        manifest_plain,
        manifest_aad,
        manifest_nonce,
        manifest_key,
    )
    manifest_region = manifest_nonce + manifest_sealed
    if len(manifest_region) != manifest_ciphertext_len:
        raise RuntimeError("manifest region length mismatch")

    payload_parts = [
        _encrypt_object(entry, dek, snapshot_id, fixed_prefix)
        for entry in entries
        if entry.kind == ENTRY_KIND_FILE
    ]
    payload_bytes = b"".join(payload_parts)
    if len(payload_bytes) != payload_region_len:
        raise RuntimeError("payload region length mismatch")

    archive = header_bytes + slots_bytes + manifest_region + payload_bytes
    if len(archive) != archive_total_len:
        raise RuntimeError("archive length mismatch")

    return archive, recovery_code, manifest
