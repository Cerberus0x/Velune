/**
 * Apate Legacy V1 protocol constants and built-in mask definitions.
 * Matches Android LegacyConstants.kt and Windows Apate v1.4.2 golden fixtures byte-for-byte.
 * Note: The 1.12 MiB ONE_KEY MP4 binary is intentionally NOT embedded; ONE_KEY is recognized
 * via exact length (1,175,741 bytes) plus streaming SHA-256 verification.
 */

export const MAX_MASK_LENGTH_EXCLUSIVE = 306783378;
export const TRAILER_LENGTH = 4;
export const MIN_LEGACY_FILE_SIZE = TRAILER_LENGTH + 1;
export const BLOCK_SIZE_BYTES = 1048576; // 1 MiB
export const MAX_BLOB_FALLBACK_BYTES = 256 * 1024 * 1024; // 256 MiB bounded download cap

export const LEGACY_CONFIDENCE = Object.freeze({
  KNOWN_MASK: "KNOWN_MASK",
  STRUCTURE_ONLY: "STRUCTURE_ONLY",
});

export const BUILT_IN_MASK_KIND = Object.freeze({
  ONE_KEY: "ONE_KEY",
  JPG: "JPG",
  MOV: "MOV",
  MP4: "MP4",
  EXE: "EXE",
});

export const SAVE_ERROR_CODE = Object.freeze({
  SAME_SOURCE_TARGET: "SAME_SOURCE_TARGET",
  SAME_SOURCE_UNVERIFIABLE: "SAME_SOURCE_UNVERIFIABLE",
  EXCEEDS_BLOB_FALLBACK_LIMIT: "EXCEEDS_BLOB_FALLBACK_LIMIT",
  DOWNLOAD_BLOCKED: "DOWNLOAD_BLOCKED",
  WRITE_ERROR: "WRITE_ERROR",
});

export const SAVE_DELIVERY_STATUS = Object.freeze({
  SAVED_TO_HANDLE: "saved-to-handle",
  DOWNLOAD_INITIATED: "download-initiated",
});

const HEX_DIGITS = "0123456789abcdef";

/**
 * Convert an even-length hex string to a Uint8Array.
 * @param {string} hex
 * @returns {Uint8Array}
 */
export function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0) {
    throw new RangeError("Hex string must have even length");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    const byte = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(byte)) {
      throw new RangeError(`Invalid hex byte at index ${i * 2}`);
    }
    out[i] = byte;
  }
  return out;
}

/**
 * Convert bytes to lowercase hexadecimal string.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    const b = bytes[i];
    out += HEX_DIGITS[(b >>> 4) & 0x0f] + HEX_DIGITS[b & 0x0f];
  }
  return out;
}

export const JPG_HEADER = new Uint8Array([0xff, 0xd8, 0xff, 0xe1]);

export const MOV_HEADER = new Uint8Array([0x6d, 0x6f, 0x6f, 0x76]);

export const MP4_HEADER = new Uint8Array([
  0x00, 0x00, 0x00, 0x20, 0x66, 0x74, 0x79, 0x70,
  0x69, 0x73, 0x6f, 0x6d, 0x00, 0x00, 0x02, 0x00,
  0x69, 0x73, 0x6f, 0x6d, 0x69, 0x73, 0x6f, 0x32,
  0x61, 0x76, 0x63, 0x31, 0x6d, 0x70, 0x34, 0x31,
]);

export const EXE_HEADER = hexToBytes(
  "4d5a90000300000004000000ffff0000b8000000000000004000000000000000" +
    "0000000000000000000000000000000000000000000000000000000080000000" +
    "0e1fba0e00b409cd21b8014ccd21546869732070726f6772616d2063616e6e6f" +
    "742062652072756e20696e20444f53206d6f64652e0d0d0a2400000000000000",
);

export const ONE_KEY_MASK_LENGTH = 1175741;
export const ONE_KEY_MASK_SHA256 =
  "2a21ca2dab1caaa34238accc403774224feec4e0b688b35db797e382c591f6d3";

export const BUILT_IN_MASKS = Object.freeze([
  Object.freeze({
    kind: BUILT_IN_MASK_KIND.ONE_KEY,
    length: ONE_KEY_MASK_LENGTH,
    fixedBytes: null,
    sha256: ONE_KEY_MASK_SHA256,
    defaultExtension: ".mp4",
  }),
  Object.freeze({
    kind: BUILT_IN_MASK_KIND.JPG,
    length: JPG_HEADER.byteLength,
    fixedBytes: JPG_HEADER,
    sha256: "f57139da457f21f5b0048400ddfb9e5b051fd393b43f6e371ad5a0e9987bf80e",
    defaultExtension: ".jpg",
  }),
  Object.freeze({
    kind: BUILT_IN_MASK_KIND.MOV,
    length: MOV_HEADER.byteLength,
    fixedBytes: MOV_HEADER,
    sha256: "b57891c72c8d6a2fc1e176a1732e1b477d937d63d30255fc7fbfec73e99a08d8",
    defaultExtension: ".mov",
  }),
  Object.freeze({
    kind: BUILT_IN_MASK_KIND.MP4,
    length: MP4_HEADER.byteLength,
    fixedBytes: MP4_HEADER,
    sha256: "b1c35f1e6d75af66f96c70ff2572346caa6812dee411ad1134cffb50e33fba5c",
    defaultExtension: ".mp4",
  }),
  Object.freeze({
    kind: BUILT_IN_MASK_KIND.EXE,
    length: EXE_HEADER.byteLength,
    fixedBytes: EXE_HEADER,
    sha256: "bfdf5e72651b4ec588bd5fc6a9f17e9e0972248146bbacc10478f48d72f29b81",
    defaultExtension: ".exe",
  }),
]);

export const BUILT_IN_MASK_LENGTHS = new Set(BUILT_IN_MASKS.map((def) => def.length));
