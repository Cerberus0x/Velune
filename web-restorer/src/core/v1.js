/**
 * Apate Legacy V1 read-only inspector and strict single-layer restorer.
 *
 * Authoritative compatibility baseline:
 * - docs/formats.md (Legacy V1 section: N <= M -> second segment empty)
 * - android/app/src/main/java/com/apate/android/core/LegacyApateCodec.kt
 * - android/app/src/main/java/com/apate/android/core/LegacyConstants.kt
 *
 * Security & correctness invariants:
 * - All offset arithmetic uses BigInt / safe integers (NEVER 32-bit bitwise ops on offsets),
 *   preserving exact byte positions above 4 GiB up to Number.MAX_SAFE_INTEGER (~8 PiB).
 * - Inspection reads only the 4-byte trailer, plus [0, M) ONLY when M matches a built-in mask length.
 * - Reveal strictly removes ONE layer per invocation and never mutates the source buffer.
 */

import {
  BLOCK_SIZE_BYTES,
  BUILT_IN_MASKS,
  BUILT_IN_MASK_LENGTHS,
  LEGACY_CONFIDENCE,
  MAX_MASK_LENGTH_EXCLUSIVE,
  MIN_LEGACY_FILE_SIZE,
  TRAILER_LENGTH,
} from "./constants.js";
import { createSha256 } from "./sha256.js";

const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);
const TRAILER_BIGINT = BigInt(TRAILER_LENGTH);
const MAX_MASK_EXCLUSIVE_BIGINT = BigInt(MAX_MASK_LENGTH_EXCLUSIVE);

export class LegacyV1Error extends Error {
  /**
   * @param {string} code
   * @param {string} messageKey
   * @param {string} message
   * @param {Record<string, unknown>} [details]
   */
  constructor(code, messageKey, message, details = undefined) {
    super(message);
    this.name = "LegacyV1Error";
    this.code = code;
    this.messageKey = messageKey;
    if (details !== undefined) {
      this.details = details;
    }
  }
}

/**
 * Create a standardized AbortError recognized across browsers, Workers, and Node.
 * @param {string} [message]
 * @returns {Error & { code: string, messageKey: string }}
 */
export function createAbortError(message = "Operation aborted") {
  const err = new Error(message);
  err.name = "AbortError";
  err.code = "ABORTED";
  err.messageKey = "errorCodes.ABORTED";
  return err;
}

/**
 * Determine whether an error represents user or signal cancellation.
 * @param {unknown} error
 * @returns {boolean}
 */
export function isAbortError(error) {
  return Boolean(
    error &&
      typeof error === "object" &&
      (error.name === "AbortError" || error.code === "ABORTED" || error.code === "ABORT_ERR"),
  );
}

/**
 * Throw AbortError if the provided AbortSignal is already aborted.
 * @param {AbortSignal | null | undefined} signal
 */
function checkAborted(signal) {
  if (signal && signal.aborted) {
    throw createAbortError();
  }
}

/**
 * Yield to the event loop when running chunked work on the browser main thread.
 * @returns {Promise<void>}
 */
function yieldToEventLoop() {
  return new Promise((resolve) => {
    setTimeout(resolve, 0);
  });
}

/**
 * Validate and convert a non-negative integer length/offset to BigInt within JS safe integer range.
 * @param {number | bigint} value
 * @returns {{ ok: true, big: bigint, num: number } | { ok: false, code: string, messageKey: string }}
 */
function validateSafeNonNegativeInt(value) {
  if (typeof value === "bigint") {
    if (value < 0n) {
      return { ok: false, code: "UNSUPPORTED_SOURCE", messageKey: "errorCodes.UNSUPPORTED_SOURCE" };
    }
    if (value > MAX_SAFE_BIGINT) {
      return { ok: false, code: "UNSAFE_OFFSET", messageKey: "errorCodes.UNSAFE_OFFSET" };
    }
    return { ok: true, big: value, num: Number(value) };
  }
  if (typeof value !== "number" || !Number.isFinite(value) || !Number.isInteger(value)) {
    return { ok: false, code: "UNSUPPORTED_SOURCE", messageKey: "errorCodes.UNSUPPORTED_SOURCE" };
  }
  if (value < 0) {
    return { ok: false, code: "UNSUPPORTED_SOURCE", messageKey: "errorCodes.UNSUPPORTED_SOURCE" };
  }
  if (!Number.isSafeInteger(value)) {
    return { ok: false, code: "UNSAFE_OFFSET", messageKey: "errorCodes.UNSAFE_OFFSET" };
  }
  return { ok: true, big: BigInt(value), num: value };
}

/**
 * Decode a 4-byte little-endian signed 32-bit integer (matches LegacyConstants.decodeMaskLengthLe).
 * @param {Uint8Array} bytes
 * @returns {number}
 */
export function decodeMaskLengthLe(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength < TRAILER_LENGTH) {
    throw new LegacyV1Error(
      "INVALID_TRAILER",
      "errorCodes.INVALID_TRAILER",
      "Legacy V1 trailer is shorter than 4 bytes",
    );
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, TRAILER_LENGTH);
  return view.getInt32(0, true);
}

/**
 * Suggest a single-layer restored filename from the disguised filename.
 * Rule: `lastDot > 0 ? name.slice(0, lastDot) : name + '.restored'`.
 * File extensions are used ONLY for output name suggestion, never for format detection.
 *
 * @param {string} filename
 * @returns {string}
 */
export function suggestRevealName(filename) {
  if (typeof filename !== "string" || filename.length === 0) {
    return "output.restored";
  }
  const lastDot = filename.lastIndexOf(".");
  return lastDot > 0 ? filename.slice(0, lastDot) : `${filename}.restored`;
}

/**
 * Coerce a range-read result to a Uint8Array and validate exact length.
 * @param {{ size: number | bigint, readRange: (offset: number, length: number) => Promise<Uint8Array | ArrayBuffer | ArrayBufferView> }} source
 * @param {bigint} offsetBig
 * @param {number} length
 * @param {bigint} sourceSizeBig
 * @param {AbortSignal | null | undefined} signal
 * @returns {Promise<Uint8Array>}
 */
async function readExactRange(source, offsetBig, length, sourceSizeBig, signal) {
  checkAborted(signal);
  if (offsetBig < 0n || length < 0 || !Number.isSafeInteger(length)) {
    throw new LegacyV1Error(
      "OUT_OF_BOUNDS",
      "errorCodes.OUT_OF_BOUNDS",
      "Requested read range has invalid offset or length",
    );
  }
  const endBig = offsetBig + BigInt(length);
  if (endBig > MAX_SAFE_BIGINT) {
    throw new LegacyV1Error(
      "UNSAFE_OFFSET",
      "errorCodes.UNSAFE_OFFSET",
      "Requested read offset exceeds JavaScript safe integer precision",
    );
  }
  if (endBig > sourceSizeBig) {
    throw new LegacyV1Error(
      "OUT_OF_BOUNDS",
      "errorCodes.OUT_OF_BOUNDS",
      "Requested read range exceeds source length",
    );
  }
  if (length === 0) {
    return new Uint8Array(0);
  }

  let raw;
  try {
    raw = await source.readRange(Number(offsetBig), length);
  } catch (err) {
    if (isAbortError(err) || err instanceof LegacyV1Error) {
      throw err;
    }
    throw new LegacyV1Error(
      "READ_ERROR",
      "errorCodes.READ_ERROR",
      err instanceof Error ? err.message : "Failed to read byte range from source",
    );
  }

  checkAborted(signal);

  let bytes;
  if (raw instanceof Uint8Array) {
    bytes = raw;
  } else if (raw instanceof ArrayBuffer) {
    bytes = new Uint8Array(raw);
  } else if (ArrayBuffer.isView(raw)) {
    bytes = new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
  } else {
    throw new LegacyV1Error(
      "READ_ERROR",
      "errorCodes.READ_ERROR",
      "Source readRange did not return binary data",
    );
  }

  if (bytes.byteLength !== length) {
    throw new LegacyV1Error(
      "SHORT_READ",
      "errorCodes.SHORT_READ",
      `Expected ${length} bytes at offset ${offsetBig.toString()}, received ${bytes.byteLength}`,
    );
  }
  return bytes;
}

/**
 * Compare two Uint8Arrays of equal length for exact byte equality.
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 * @returns {boolean}
 */
function bytesEqual(a, b) {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  for (let i = 0; i < a.byteLength; i += 1) {
    if (a[i] !== b[i]) {
      return false;
    }
  }
  return true;
}

/**
 * Check whether [0, maskLength) matches a known built-in Legacy V1 mask.
 * Only called when maskLength is in BUILT_IN_MASK_LENGTHS; never scans custom mask lengths.
 *
 * @param {object} source
 * @param {number} maskLength
 * @param {bigint} sourceSizeBig
 * @param {AbortSignal | null | undefined} signal
 * @param {boolean} yieldToMain
 * @returns {Promise<'ONE_KEY' | 'JPG' | 'MOV' | 'MP4' | 'EXE' | null>}
 */
async function recognizeBuiltInMask(source, maskLength, sourceSizeBig, signal, yieldToMain) {
  if (!BUILT_IN_MASK_LENGTHS.has(maskLength)) {
    return null;
  }

  const candidates = BUILT_IN_MASKS.filter((def) => def.length === maskLength);
  if (candidates.length === 0) {
    return null;
  }

  const fixedCandidates = candidates.filter((def) => def.fixedBytes !== null);
  if (fixedCandidates.length > 0) {
    const header = await readExactRange(source, 0n, maskLength, sourceSizeBig, signal);
    for (const def of fixedCandidates) {
      if (bytesEqual(header, def.fixedBytes)) {
        return def.kind;
      }
    }
  }

  const hashCandidates = candidates.filter((def) => def.fixedBytes === null);
  if (hashCandidates.length > 0) {
    const hasher = createSha256();
    let offset = 0n;
    const targetBig = BigInt(maskLength);
    const blockBig = BigInt(BLOCK_SIZE_BYTES);

    while (offset < targetBig) {
      checkAborted(signal);
      const remaining = targetBig - offset;
      const count = Number(remaining < blockBig ? remaining : blockBig);
      const chunk = await readExactRange(source, offset, count, sourceSizeBig, signal);
      hasher.update(chunk);
      offset += BigInt(count);
      if (yieldToMain && offset < targetBig) {
        await yieldToEventLoop();
      }
    }

    const digest = hasher.digestHex();
    for (const def of hashCandidates) {
      if (digest === def.sha256) {
        return def.kind;
      }
    }
  }

  return null;
}

/**
 * Create a bounded read-only byte-range source from a browser Blob or File.
 *
 * @param {Blob & { name?: string }} blob
 * @returns {{ size: number, name: string, readRange: (offset: number, length: number) => Promise<Uint8Array> }}
 */
export function createBlobSource(blob) {
  if (!blob || typeof blob.slice !== "function" || typeof blob.size !== "number") {
    throw new LegacyV1Error(
      "UNSUPPORTED_SOURCE",
      "errorCodes.UNSUPPORTED_SOURCE",
      "Expected a Blob or File with size and slice()",
    );
  }
  const size = blob.size;
  const name = typeof blob.name === "string" ? blob.name : "";

  return {
    size,
    name,
    async readRange(offset, length) {
      const checkedOffset = validateSafeNonNegativeInt(offset);
      const checkedLength = validateSafeNonNegativeInt(length);
      if (!checkedOffset.ok) {
        throw new LegacyV1Error(checkedOffset.code, checkedOffset.messageKey, "Invalid read offset");
      }
      if (!checkedLength.ok) {
        throw new LegacyV1Error(checkedLength.code, checkedLength.messageKey, "Invalid read length");
      }
      const endBig = checkedOffset.big + checkedLength.big;
      if (endBig > MAX_SAFE_BIGINT) {
        throw new LegacyV1Error(
          "UNSAFE_OFFSET",
          "errorCodes.UNSAFE_OFFSET",
          "Read range exceeds safe integer precision",
        );
      }
      if (endBig > BigInt(size)) {
        throw new LegacyV1Error(
          "OUT_OF_BOUNDS",
          "errorCodes.OUT_OF_BOUNDS",
          "Requested Blob slice exceeds file size",
        );
      }
      if (checkedLength.num === 0) {
        return new Uint8Array(0);
      }
      const slice = blob.slice(checkedOffset.num, Number(endBig));
      const buffer = await slice.arrayBuffer();
      const bytes = new Uint8Array(buffer);
      if (bytes.byteLength !== checkedLength.num) {
        throw new LegacyV1Error(
          "SHORT_READ",
          "errorCodes.SHORT_READ",
          `Blob slice returned ${bytes.byteLength} bytes, expected ${checkedLength.num}`,
        );
      }
      return bytes;
    },
  };
}

/**
 * Create a read-only byte-range source over an in-memory Uint8Array (helpful for tests).
 * Copies on read so source bytes can never be mutated downstream.
 *
 * @param {Uint8Array} bytes
 * @param {string} [name]
 * @returns {{ size: number, name: string, readRange: (offset: number, length: number) => Promise<Uint8Array> }}
 */
export function createUint8ArraySource(bytes, name = "") {
  if (!(bytes instanceof Uint8Array)) {
    throw new LegacyV1Error(
      "UNSUPPORTED_SOURCE",
      "errorCodes.UNSUPPORTED_SOURCE",
      "Expected a Uint8Array source",
    );
  }
  const size = bytes.byteLength;
  return {
    size,
    name,
    async readRange(offset, length) {
      if (
        !Number.isSafeInteger(offset) ||
        !Number.isSafeInteger(length) ||
        offset < 0 ||
        length < 0 ||
        offset + length > size
      ) {
        throw new LegacyV1Error(
          "OUT_OF_BOUNDS",
          "errorCodes.OUT_OF_BOUNDS",
          "Requested range is out of bounds",
        );
      }
      return bytes.slice(offset, offset + length);
    },
  };
}

/**
 * Inspect a read-only source for Legacy V1 structure and built-in mask confidence.
 *
 * @param {{ size: number | bigint, name?: string, readRange: (offset: number, length: number) => Promise<Uint8Array> }} source
 * @param {{ signal?: AbortSignal, yieldToMain?: boolean }} [options]
 * @returns {Promise<
 *   | {
 *       ok: true,
 *       fileSize: number,
 *       maskLength: number,
 *       originalLength: number,
 *       savedHeadLength: number,
 *       tailStart: number,
 *       confidence: 'KNOWN_MASK' | 'STRUCTURE_ONLY',
 *       recognizedMask: 'ONE_KEY' | 'JPG' | 'MOV' | 'MP4' | 'EXE' | null,
 *       suggestedOutputName: string,
 *     }
 *   | { ok: false, code: string, messageKey: string, detail?: string }
 * >}
 */
export async function inspectLegacyV1(source, options = {}) {
  const signal = options?.signal;
  const yieldToMain = Boolean(options?.yieldToMain);
  checkAborted(signal);

  if (!source || typeof source.readRange !== "function") {
    return {
      ok: false,
      code: "UNSUPPORTED_SOURCE",
      messageKey: "errorCodes.UNSUPPORTED_SOURCE",
    };
  }

  const sizeCheck = validateSafeNonNegativeInt(source.size);
  if (!sizeCheck.ok) {
    return {
      ok: false,
      code: sizeCheck.code,
      messageKey: sizeCheck.messageKey,
    };
  }

  const fileSizeBig = sizeCheck.big;
  const fileSize = sizeCheck.num;

  if (fileSizeBig < BigInt(MIN_LEGACY_FILE_SIZE)) {
    return {
      ok: false,
      code: "FILE_TOO_SHORT",
      messageKey: "errorCodes.FILE_TOO_SHORT",
    };
  }

  let trailerBytes;
  try {
    trailerBytes = await readExactRange(
      source,
      fileSizeBig - TRAILER_BIGINT,
      TRAILER_LENGTH,
      fileSizeBig,
      signal,
    );
  } catch (err) {
    if (isAbortError(err)) {
      throw err;
    }
    if (err instanceof LegacyV1Error) {
      return {
        ok: false,
        code: err.code,
        messageKey: err.messageKey,
        detail: err.message,
      };
    }
    return {
      ok: false,
      code: "READ_ERROR",
      messageKey: "errorCodes.READ_ERROR",
      detail: err instanceof Error ? err.message : String(err),
    };
  }

  const maskLength = decodeMaskLengthLe(trailerBytes);
  const maskLengthBig = BigInt(maskLength);

  if (maskLength < 1 || maskLengthBig >= MAX_MASK_EXCLUSIVE_BIGINT) {
    return {
      ok: false,
      code: "INVALID_MASK_LENGTH",
      messageKey: "errorCodes.INVALID_MASK_LENGTH",
    };
  }

  const originalLengthBig = fileSizeBig - maskLengthBig - TRAILER_BIGINT;
  if (originalLengthBig < 0n) {
    return {
      ok: false,
      code: "NEGATIVE_ORIGINAL_LENGTH",
      messageKey: "errorCodes.NEGATIVE_ORIGINAL_LENGTH",
    };
  }

  const savedHeadLengthBig = originalLengthBig < maskLengthBig ? originalLengthBig : maskLengthBig;
  const tailStartBig = originalLengthBig > maskLengthBig ? originalLengthBig : maskLengthBig;

  if (tailStartBig + savedHeadLengthBig + TRAILER_BIGINT !== fileSizeBig) {
    return {
      ok: false,
      code: "INVALID_LAYOUT",
      messageKey: "errorCodes.INVALID_LAYOUT",
    };
  }

  let recognizedMask = null;
  try {
    recognizedMask = await recognizeBuiltInMask(
      source,
      maskLength,
      fileSizeBig,
      signal,
      yieldToMain,
    );
  } catch (err) {
    if (isAbortError(err)) {
      throw err;
    }
    if (err instanceof LegacyV1Error) {
      return {
        ok: false,
        code: err.code,
        messageKey: err.messageKey,
        detail: err.message,
      };
    }
    return {
      ok: false,
      code: "READ_ERROR",
      messageKey: "errorCodes.READ_ERROR",
      detail: err instanceof Error ? err.message : String(err),
    };
  }

  return {
    ok: true,
    fileSize,
    maskLength,
    originalLength: Number(originalLengthBig),
    savedHeadLength: Number(savedHeadLengthBig),
    tailStart: Number(tailStartBig),
    confidence: recognizedMask ? LEGACY_CONFIDENCE.KNOWN_MASK : LEGACY_CONFIDENCE.STRUCTURE_ONLY,
    recognizedMask,
    suggestedOutputName: suggestRevealName(typeof source.name === "string" ? source.name : ""),
  };
}

/**
 * Re-validate inspection layout and trailer against source before writing any output bytes.
 * @param {object} source
 * @param {object} inspection
 * @param {AbortSignal | null | undefined} signal
 * @returns {Promise<{ fileSizeBig: bigint, maskLengthBig: bigint, originalLengthBig: bigint, savedHeadLengthBig: bigint, tailStartBig: bigint }>}
 */
async function verifyInspectionMatchesSource(source, inspection, signal) {
  if (!source || typeof source.readRange !== "function") {
    throw new LegacyV1Error(
      "UNSUPPORTED_SOURCE",
      "errorCodes.UNSUPPORTED_SOURCE",
      "Invalid read-only source",
    );
  }
  if (!inspection || inspection.ok !== true) {
    throw new LegacyV1Error(
      "INVALID_LAYOUT",
      "errorCodes.INVALID_LAYOUT",
      "Cannot reveal without a valid Legacy V1 inspection result",
    );
  }

  const sizeCheck = validateSafeNonNegativeInt(source.size);
  const inspSizeCheck = validateSafeNonNegativeInt(inspection.fileSize);
  const maskCheck = validateSafeNonNegativeInt(inspection.maskLength);
  const origCheck = validateSafeNonNegativeInt(inspection.originalLength);
  const headCheck = validateSafeNonNegativeInt(inspection.savedHeadLength);
  const tailCheck = validateSafeNonNegativeInt(inspection.tailStart);

  if (
    !sizeCheck.ok ||
    !inspSizeCheck.ok ||
    !maskCheck.ok ||
    !origCheck.ok ||
    !headCheck.ok ||
    !tailCheck.ok
  ) {
    throw new LegacyV1Error(
      "INVALID_LAYOUT",
      "errorCodes.INVALID_LAYOUT",
      "Inspection fields contain invalid integer values",
    );
  }

  if (sizeCheck.big !== inspSizeCheck.big) {
    throw new LegacyV1Error(
      "SHORT_READ",
      "errorCodes.SHORT_READ",
      "Source file size changed since inspection",
    );
  }

  const fileSizeBig = sizeCheck.big;
  const maskLengthBig = maskCheck.big;
  const originalLengthBig = origCheck.big;
  const savedHeadLengthBig = headCheck.big;
  const tailStartBig = tailCheck.big;

  if (
    fileSizeBig < BigInt(MIN_LEGACY_FILE_SIZE) ||
    maskLengthBig < 1n ||
    maskLengthBig >= MAX_MASK_EXCLUSIVE_BIGINT
  ) {
    throw new LegacyV1Error(
      "INVALID_MASK_LENGTH",
      "errorCodes.INVALID_MASK_LENGTH",
      "Inspection mask length is out of bounds",
    );
  }

  const expectedOriginal = fileSizeBig - maskLengthBig - TRAILER_BIGINT;
  const expectedHead = expectedOriginal < maskLengthBig ? expectedOriginal : maskLengthBig;
  const expectedTail = expectedOriginal > maskLengthBig ? expectedOriginal : maskLengthBig;

  if (
    expectedOriginal < 0n ||
    originalLengthBig !== expectedOriginal ||
    savedHeadLengthBig !== expectedHead ||
    tailStartBig !== expectedTail ||
    tailStartBig + savedHeadLengthBig + TRAILER_BIGINT !== fileSizeBig
  ) {
    throw new LegacyV1Error(
      "INVALID_LAYOUT",
      "errorCodes.INVALID_LAYOUT",
      "Inspection layout equation does not hold",
    );
  }

  const trailer = await readExactRange(
    source,
    fileSizeBig - TRAILER_BIGINT,
    TRAILER_LENGTH,
    fileSizeBig,
    signal,
  );
  const trailerMaskLen = decodeMaskLengthLe(trailer);
  if (BigInt(trailerMaskLen) !== maskLengthBig) {
    throw new LegacyV1Error(
      "INVALID_TRAILER",
      "errorCodes.INVALID_TRAILER",
      "Source trailer changed since inspection",
    );
  }

  return {
    fileSizeBig,
    maskLengthBig,
    originalLengthBig,
    savedHeadLengthBig,
    tailStartBig,
  };
}

/**
 * Reveal strictly ONE Legacy V1 layer into `sink`.
 *
 * Algorithm:
 * 1. Read `[T, T + H)` backwards in blocks up to `BLOCK_SIZE_BYTES` (1 MiB), reverse each block
 *    into a fresh Uint8Array (never mutating source buffers), update output SHA-256, and write to `sink`.
 * 2. ONLY when `N > H` (equivalently `N > M`), copy `[H, N)` sequentially in 1 MiB blocks,
 *    updating output SHA-256 and writing to `sink`. When `N <= M`, this second segment is empty.
 * 3. Returns `{ bytesWritten, outputSha256 }`. Note: `outputSha256` hashes only the written bytes
 *    for verification; Legacy V1 has no embedded original full-file digest.
 *
 * @param {{ size: number | bigint, name?: string, readRange: (offset: number, length: number) => Promise<Uint8Array> }} source
 * @param {object} inspection
 * @param {{ write: (chunk: Uint8Array) => Promise<void> | void }} sink
 * @param {{
 *   signal?: AbortSignal,
 *   onProgress?: (progress: { bytesWritten: number, totalBytes: number, phase: string }) => void,
 *   blockSize?: number,
 *   yieldToMain?: boolean,
 * }} [options]
 * @returns {Promise<{ bytesWritten: number, outputSha256: string }>}
 */
export async function revealOneLayer(source, inspection, sink, options = {}) {
  const signal = options?.signal;
  const onProgress = typeof options?.onProgress === "function" ? options.onProgress : null;
  const yieldToMain = Boolean(options?.yieldToMain);
  const blockSize =
    typeof options?.blockSize === "number" &&
    Number.isSafeInteger(options.blockSize) &&
    options.blockSize >= 1 &&
    options.blockSize <= BLOCK_SIZE_BYTES
      ? options.blockSize
      : BLOCK_SIZE_BYTES;
  const blockSizeBig = BigInt(blockSize);

  checkAborted(signal);

  if (!sink || typeof sink.write !== "function") {
    throw new LegacyV1Error(
      "UNSUPPORTED_SOURCE",
      "errorCodes.UNSUPPORTED_SOURCE",
      "Output sink must implement write(chunk)",
    );
  }

  const {
    fileSizeBig,
    originalLengthBig,
    savedHeadLengthBig,
    tailStartBig,
  } = await verifyInspectionMatchesSource(source, inspection, signal);

  const totalBytes = Number(originalLengthBig);
  const hasher = createSha256();
  let bytesWrittenBig = 0n;

  // Phase 1: Restore reversed header bytes from [T, T + H) reading backwards from T + H down to T.
  let restoredBig = 0n;
  while (restoredBig < savedHeadLengthBig) {
    checkAborted(signal);
    const remainingBig = savedHeadLengthBig - restoredBig;
    const count = Number(remainingBig < blockSizeBig ? remainingBig : blockSizeBig);
    const tailOffsetBig = tailStartBig + (savedHeadLengthBig - restoredBig - BigInt(count));

    const raw = await readExactRange(source, tailOffsetBig, count, fileSizeBig, signal);
    checkAborted(signal);

    const reversed = new Uint8Array(count);
    for (let i = 0; i < count; i += 1) {
      reversed[i] = raw[count - 1 - i];
    }

    hasher.update(reversed);
    await sink.write(reversed);

    restoredBig += BigInt(count);
    bytesWrittenBig += BigInt(count);

    if (onProgress) {
      onProgress({
        bytesWritten: Number(bytesWrittenBig),
        totalBytes,
        phase: "restore-head",
      });
    }
    if (yieldToMain) {
      await yieldToEventLoop();
    }
  }

  // Phase 2: Copy [H, N) sequentially ONLY when N > H (i.e. N > M). When N <= M, second segment is empty.
  if (originalLengthBig > savedHeadLengthBig) {
    let cursorBig = savedHeadLengthBig;
    while (cursorBig < originalLengthBig) {
      checkAborted(signal);
      const remainingBig = originalLengthBig - cursorBig;
      const count = Number(remainingBig < blockSizeBig ? remainingBig : blockSizeBig);

      const raw = await readExactRange(source, cursorBig, count, fileSizeBig, signal);
      checkAborted(signal);

      const chunk =
        raw.byteOffset === 0 && raw.byteLength === raw.buffer.byteLength ? raw : raw.slice();

      hasher.update(chunk);
      await sink.write(chunk);

      cursorBig += BigInt(count);
      bytesWrittenBig += BigInt(count);

      if (onProgress) {
        onProgress({
          bytesWritten: Number(bytesWrittenBig),
          totalBytes,
          phase: "copy-payload",
        });
      }
      if (yieldToMain) {
        await yieldToEventLoop();
      }
    }
  }

  checkAborted(signal);

  if (bytesWrittenBig !== originalLengthBig) {
    throw new LegacyV1Error(
      "INVALID_LAYOUT",
      "errorCodes.INVALID_LAYOUT",
      `Reveal wrote ${bytesWrittenBig.toString()} bytes, expected ${originalLengthBig.toString()}`,
    );
  }

  if (onProgress) {
    onProgress({
      bytesWritten: Number(bytesWrittenBig),
      totalBytes,
      phase: "finalize",
    });
  }

  return {
    bytesWritten: Number(bytesWrittenBig),
    outputSha256: hasher.digestHex(),
  };
}
