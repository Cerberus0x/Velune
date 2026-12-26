import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";

import {
  Sha256,
  createSha256,
  sha256Bytes,
  sha256Hex as pureSha256Hex,
} from "../../src/core/sha256.js";
import {
  BLOCK_SIZE_BYTES,
  MAX_BLOB_FALLBACK_BYTES as CORE_MAX_BLOB_FALLBACK_BYTES,
  MAX_MASK_LENGTH_EXCLUSIVE,
  ONE_KEY_MASK_LENGTH,
  ONE_KEY_MASK_SHA256,
} from "../../src/core/constants.js";
import {
  LegacyV1Error,
  createAbortError,
  createBlobSource,
  createUint8ArraySource,
  inspectLegacyV1,
  isAbortError,
  revealOneLayer,
  suggestRevealName,
} from "../../src/core/v1.js";
import {
  MAX_BLOB_FALLBACK_BYTES,
  SAVE_DELIVERY_STATUS,
  SAVE_ERROR_CODE,
  SAVE_TARGET_STATE,
  STREAMING_DISABLED_REASON,
  classifySaveLifecycleOutcome,
  detectSaveCapabilities,
  hasVerifiableSourceHandle,
  pickAndSaveReveal,
  resolveEffectiveSaveMode,
  validateTargetFileName,
} from "../../src/io/save.js";
import { ExecutionBridge } from "../../src/ui/runner.js";
import {
  attachV1Worker,
  createV1WorkerRunner,
} from "../../src/worker/v1Worker.js";
import {
  createDirectorySaveEnv,
  createMockDirectory,
  makeDomError,
} from "../helpers/mock-fsa.mjs";
import { renderAppShell } from "../../src/ui/template.js";
import {
  mountBundledRestorerUiFromHtml,
  mountRestorerUi,
} from "../helpers/ui-harness.mjs";

function directoryFromUrl(url) {
  const pathname = decodeURIComponent(new URL(url).pathname);
  const normalized =
    process.platform === "win32" && /^\/[A-Za-z]:\//.test(pathname)
      ? pathname.slice(1)
      : pathname;
  return path.dirname(normalized);
}

const MODULE_DIR = directoryFromUrl(import.meta.url);
const SOURCE_DIR = path.resolve(MODULE_DIR, "../../src");

const JPG_HEADER_BYTES = new Uint8Array([0xff, 0xd8, 0xff, 0xe1]);

function cryptoHash(data) {
  return createHash("sha256").update(data).digest("hex");
}

function deterministicBytes(length, seed = 0x51a7c0de) {
  const out = new Uint8Array(length);
  let x = seed >>> 0;
  for (let i = 0; i < length; i += 1) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    out[i] = (x >>> 24) & 0xff;
  }
  return out;
}

function trailerBytes(maskLength) {
  const buffer = Buffer.alloc(4);
  buffer.writeInt32LE(maskLength, 0);
  return new Uint8Array(buffer);
}

/**
 * Sparse virtual source that can represent >4 GiB logical files without
 * allocating the body. Only the tiny overlays are materialized on read.
 */
function createVirtualSource({ size, overlays = [], name = "", onRead = null }) {
  assert.ok(Number.isSafeInteger(size) && size >= 0);
  const reads = [];

  const source = {
    size,
    name,
    reads,
    async readRange(offset, length) {
      if (
        !Number.isSafeInteger(offset) ||
        !Number.isSafeInteger(length) ||
        offset < 0 ||
        length < 0 ||
        offset + length > size
      ) {
        throw new RangeError(
          `Virtual source out of bounds: offset=${offset} length=${length} size=${size}`,
        );
      }
      reads.push({ offset, length });
      if (onRead) {
        await onRead({ offset, length, callIndex: reads.length - 1 });
      }
      const out = new Uint8Array(length);
      for (const overlay of overlays) {
        const start = Math.max(offset, overlay.offset);
        const end = Math.min(
          offset + length,
          overlay.offset + overlay.bytes.byteLength,
        );
        if (start < end) {
          out.set(
            overlay.bytes.subarray(
              start - overlay.offset,
              end - overlay.offset,
            ),
            start - offset,
          );
        }
      }
      return out;
    },
  };

  return source;
}

function countedSource(base) {
  const reads = [];
  const source = {
    size: base.size,
    name: base.name || "",
    async readRange(offset, length) {
      const chunk = await base.readRange(offset, length);
      reads.push({ offset, length });
      return chunk;
    },
  };
  return { source, reads };
}

/**
 * Build a Legacy V1 disguised file for arbitrary original bytes and mask bytes.
 * Layout: [mask M][payload N-H if N>M][reversed head H][int32le M at last 4].
 */
function buildDisguisedBytes(originalInput, maskInput = JPG_HEADER_BYTES) {
  const original =
    originalInput instanceof Uint8Array
      ? originalInput
      : new Uint8Array(originalInput);
  const mask =
    maskInput instanceof Uint8Array ? maskInput : new Uint8Array(maskInput);
  const n = original.byteLength;
  const m = mask.byteLength;
  const savedHead = Math.min(n, m);
  const tailStart = Math.max(n, m);

  const file = new Uint8Array(n + m + 4);
  file.set(mask, 0);
  if (n > m) {
    file.set(original.subarray(m, n), m);
  }
  for (let i = 0; i < savedHead; i += 1) {
    file[tailStart + i] = original[savedHead - 1 - i];
  }
  new DataView(file.buffer).setInt32(file.byteLength - 4, m, true);
  return file;
}

test("pure JS Sha256 matches node:crypto for boundary lengths and arbitrary chunk sizes", () => {
  const lengths = [0, 55, 56, 63, 64, 65, 128, 131073];

  for (const length of lengths) {
    const data = deterministicBytes(length, 0x1000 + length);
    const expected = cryptoHash(data);

    assert.equal(pureSha256Hex(data), expected, `sha256Hex len=${length}`);
    assert.equal(
      Buffer.from(sha256Bytes(data)).toString("hex"),
      expected,
      `sha256Bytes len=${length}`,
    );

    const chunkSizes = [
      ...new Set([
        1,
        2,
        3,
        7,
        13,
        31,
        55,
        56,
        63,
        64,
        65,
        127,
        128,
        257,
        1024,
        4096,
        BLOCK_SIZE_BYTES,
        length + 1,
      ]),
    ].filter((size) => Number.isSafeInteger(size) && size > 0);

    for (const chunkSize of chunkSizes) {
      const hasher = new Sha256();
      for (let offset = 0; offset < data.length; offset += chunkSize) {
        hasher.update(
          data.subarray(offset, Math.min(data.length, offset + chunkSize)),
        );
      }
      assert.equal(
        hasher.digestHex(),
        expected,
        `streaming len=${length} chunkSize=${chunkSize}`,
      );
      assert.equal(
        hasher.digestHex(),
        expected,
        `digestHex must be repeatable len=${length} chunkSize=${chunkSize}`,
      );
      assert.equal(
        Buffer.from(hasher.digest()).toString("hex"),
        expected,
        `digest bytes len=${length} chunkSize=${chunkSize}`,
      );
    }
  }

  const reuseData = deterministicBytes(777, 0xfeedface);
  const reusable = createSha256();
  reusable.update(reuseData);
  assert.equal(reusable.digestHex(), cryptoHash(reuseData));
  reusable.reset();
  reusable.update(reuseData.subarray(0, 300)).update(reuseData.subarray(300));
  assert.equal(reusable.digestHex(), cryptoHash(reuseData));
});

test("length validation covers short files, invalid mask lengths, negative original length, and upper bound", async () => {
  assert.equal(MAX_MASK_LENGTH_EXCLUSIVE, 306783378);
  assert.equal(ONE_KEY_MASK_LENGTH, 1175741);

  for (const length of [0, 1, 4]) {
    const emptyBytes = new Uint8Array(length);
    for (const [label, source] of [
      ["Uint8Array", createUint8ArraySource(emptyBytes)],
      ["Blob", createBlobSource(new Blob([emptyBytes]))],
    ]) {
      const result = await inspectLegacyV1(source);
      assert.equal(result.ok, false, `L=${length} (${label}) must fail`);
      assert.equal(
        result.code,
        "FILE_TOO_SHORT",
        `L=${length} (${label}) error code`,
      );
      assert.equal(result.messageKey, "errorCodes.FILE_TOO_SHORT");
    }
  }

  for (const invalidMaskLength of [0, -1, -2147483648, 306783378]) {
    const size =
      invalidMaskLength === 306783378 ? invalidMaskLength + 5 : 32;
    const source = createVirtualSource({
      size,
      name: `invalid-mask-${invalidMaskLength}.bin`,
      overlays: [{ offset: size - 4, bytes: trailerBytes(invalidMaskLength) }],
    });
    const result = await inspectLegacyV1(source);
    assert.equal(
      result.ok,
      false,
      `M=${invalidMaskLength} must be rejected`,
    );
    assert.equal(result.code, "INVALID_MASK_LENGTH");
    assert.equal(result.messageKey, "errorCodes.INVALID_MASK_LENGTH");
    assert.deepEqual(source.reads, [{ offset: size - 4, length: 4 }]);
  }

  const negativeSize = 12;
  const negativeSource = createVirtualSource({
    size: negativeSize,
    overlays: [{ offset: negativeSize - 4, bytes: trailerBytes(9) }],
  });
  const negativeResult = await inspectLegacyV1(negativeSource);
  assert.equal(negativeResult.ok, false);
  assert.equal(negativeResult.code, "NEGATIVE_ORIGINAL_LENGTH");
  assert.equal(
    negativeResult.messageKey,
    "errorCodes.NEGATIVE_ORIGINAL_LENGTH",
  );

  const upperMaskLength = 306783377;
  const upperOriginalLength = 1;
  const upperSize = upperMaskLength + upperOriginalLength + 4;
  const upperSource = createVirtualSource({
    size: upperSize,
    name: "upper-bound.bin",
    overlays: [
      { offset: upperSize - 4, bytes: trailerBytes(upperMaskLength) },
    ],
  });
  const upperResult = await inspectLegacyV1(upperSource);
  assert.equal(upperResult.ok, true);
  assert.equal(upperResult.fileSize, upperSize);
  assert.equal(upperResult.maskLength, upperMaskLength);
  assert.equal(upperResult.originalLength, upperOriginalLength);
  assert.equal(upperResult.savedHeadLength, 1);
  assert.equal(upperResult.tailStart, upperMaskLength);
  assert.equal(upperResult.confidence, "STRUCTURE_ONLY");
  assert.equal(upperResult.recognizedMask, null);
  assert.deepEqual(upperSource.reads, [{ offset: upperSize - 4, length: 4 }]);
});

test("ordinary non-Apate file with tail in [1, L-4] is STRUCTURE_ONLY with recognizedMask null", async () => {
  const text = Buffer.from(
    "This is a plain text document, not an Apate Legacy V1 container.\n",
    "utf8",
  );
  const craftedMaskLength = 17;
  const file = new Uint8Array(text.length + 4);
  file.set(text, 0);
  file.set(trailerBytes(craftedMaskLength), text.length);

  const length = file.length;
  assert.ok(craftedMaskLength >= 1 && craftedMaskLength <= length - 4);

  const counted = countedSource(
    createUint8ArraySource(file, "ordinary-document.txt"),
  );
  const result = await inspectLegacyV1(counted.source);

  assert.equal(result.ok, true);
  assert.equal(result.fileSize, length);
  assert.equal(result.maskLength, craftedMaskLength);
  assert.equal(result.originalLength, length - craftedMaskLength - 4);
  assert.equal(result.confidence, "STRUCTURE_ONLY");
  assert.equal(result.recognizedMask, null);
  assert.notEqual(result.confidence, "KNOWN_MASK");
  assert.deepEqual(counted.reads, [{ offset: length - 4, length: 4 }]);
});

test("pseudo built-in lengths with wrong header or wrong ONE_KEY digest degrade to STRUCTURE_ONLY", async () => {
  // M=4 matches a built-in mask length, but the head is neither JPG nor MOV.
  const size4 = 32;
  const bytes4 = new Uint8Array(size4);
  bytes4.fill(0x42);
  bytes4.set(new Uint8Array([0x00, 0x01, 0x02, 0x03]), 0);
  bytes4.set(trailerBytes(4), size4 - 4);

  const counted4 = countedSource(
    createUint8ArraySource(bytes4, "pseudo-header.jpg"),
  );
  const result4 = await inspectLegacyV1(counted4.source);
  assert.equal(result4.ok, true);
  assert.equal(result4.maskLength, 4);
  assert.equal(result4.originalLength, size4 - 4 - 4);
  assert.equal(result4.confidence, "STRUCTURE_ONLY");
  assert.equal(result4.recognizedMask, null);
  assert.deepEqual(counted4.reads, [
    { offset: size4 - 4, length: 4 },
    { offset: 0, length: 4 },
  ]);

  // M=1175741 matches the ONE_KEY length, but its SHA-256 is not ONE_KEY's.
  const oneKeySize = ONE_KEY_MASK_LENGTH + 1 + 4;
  const oneKeyBytes = new Uint8Array(oneKeySize);
  oneKeyBytes.set(trailerBytes(ONE_KEY_MASK_LENGTH), oneKeySize - 4);
  assert.notEqual(
    cryptoHash(oneKeyBytes.subarray(0, ONE_KEY_MASK_LENGTH)),
    ONE_KEY_MASK_SHA256,
  );

  const countedOneKey = countedSource(
    createUint8ArraySource(oneKeyBytes, "pseudo-onekey.mp4"),
  );
  const resultOneKey = await inspectLegacyV1(countedOneKey.source);
  assert.equal(resultOneKey.ok, true);
  assert.equal(resultOneKey.maskLength, ONE_KEY_MASK_LENGTH);
  assert.equal(resultOneKey.originalLength, 1);
  assert.equal(resultOneKey.savedHeadLength, 1);
  assert.equal(resultOneKey.tailStart, ONE_KEY_MASK_LENGTH);
  assert.equal(resultOneKey.confidence, "STRUCTURE_ONLY");
  assert.equal(resultOneKey.recognizedMask, null);
  assert.deepEqual(countedOneKey.reads, [
    { offset: oneKeySize - 4, length: 4 },
    { offset: 0, length: BLOCK_SIZE_BYTES },
    {
      offset: BLOCK_SIZE_BYTES,
      length: ONE_KEY_MASK_LENGTH - BLOCK_SIZE_BYTES,
    },
  ]);
});

test("virtual >4 GiB source locates T=5,000,000,000 without 32-bit truncation", async () => {
  const fileSize = 5_000_000_008;
  const maskLength = 4;
  const originalLength = 5_000_000_000;
  const tailStart = 5_000_000_000;
  const storedReversedHead = new Uint8Array([0x44, 0x33, 0x22, 0x11]);
  const expectedReversedHead = [0x11, 0x22, 0x33, 0x44];

  const source = createVirtualSource({
    size: fileSize,
    name: "over-4g.bin.jpg",
    overlays: [
      { offset: 0, bytes: JPG_HEADER_BYTES },
      { offset: tailStart, bytes: storedReversedHead },
      { offset: fileSize - 4, bytes: trailerBytes(maskLength) },
    ],
  });

  const inspection = await inspectLegacyV1(source);
  assert.equal(inspection.ok, true);
  assert.equal(inspection.fileSize, fileSize);
  assert.equal(inspection.maskLength, maskLength);
  assert.equal(inspection.originalLength, originalLength);
  assert.equal(inspection.savedHeadLength, 4);
  assert.equal(inspection.tailStart, tailStart);
  assert.equal(inspection.confidence, "KNOWN_MASK");
  assert.equal(inspection.recognizedMask, "JPG");
  assert.deepEqual(source.reads, [
    { offset: 5_000_000_004, length: 4 },
    { offset: 0, length: 4 },
  ]);

  const controller = new AbortController();
  const written = [];
  const sink = {
    async write(chunk) {
      written.push(new Uint8Array(chunk));
      if (written.length === 1) {
        controller.abort();
      }
    },
  };

  await assert.rejects(
    () =>
      revealOneLayer(source, inspection, sink, {
        signal: controller.signal,
      }),
    (err) =>
      isAbortError(err) &&
      err.name === "AbortError" &&
      err.code === "ABORTED",
  );

  assert.equal(written.length, 1);
  assert.deepEqual(
    Array.from(written[0]),
    expectedReversedHead,
    "head bytes must be read from exactly T=5,000,000,000 and reversed",
  );
  assert.deepEqual(
    source.reads.slice(2),
    [
      { offset: 5_000_000_004, length: 4 },
      { offset: 5_000_000_000, length: 4 },
    ],
    "reveal must verify trailer at L-4 then read tail at T without truncation",
  );
});

test("suggestRevealName handles no suffix, leading dot, multi-dot, and Unicode names", () => {
  const cases = [
    ["plainfile", "plainfile.restored"],
    [".secret", ".secret.restored"],
    ["a.b.c.mp4", "a.b.c"],
    ["中文文件名.mp4", "中文文件名"],
    ["照片📷.jpg", "照片📷"],
    ["无扩展名中文文件", "无扩展名中文文件.restored"],
    [".隐藏文件", ".隐藏文件.restored"],
    ["报告.最终版.pdf", "报告.最终版"],
    ["", "output.restored"],
  ];
  for (const [input, expected] of cases) {
    assert.equal(suggestRevealName(input), expected, `input=${JSON.stringify(input)}`);
  }
});

test("AbortSignal cancels inspectLegacyV1 midway and stops further range reads", async () => {
  const controller = new AbortController();
  const maskLength = ONE_KEY_MASK_LENGTH;
  const fileSize = maskLength + 1 + 4;
  const reads = [];
  let calls = 0;

  const source = {
    size: fileSize,
    name: "cancelled-inspect.bin.mp4",
    async readRange(offset, length) {
      calls += 1;
      reads.push({ offset, length });
      if (calls === 2) {
        controller.abort();
      }
      const out = new Uint8Array(length);
      if (offset === fileSize - 4 && length === 4) {
        out.set(trailerBytes(maskLength));
      }
      return out;
    },
  };

  await assert.rejects(
    () => inspectLegacyV1(source, { signal: controller.signal }),
    (err) =>
      isAbortError(err) &&
      err.name === "AbortError" &&
      err.code === "ABORTED",
  );

  assert.equal(controller.signal.aborted, true);
  assert.equal(calls, 2, "no reads may continue after abort");
  assert.deepEqual(reads, [
    { offset: fileSize - 4, length: 4 },
    { offset: 0, length: BLOCK_SIZE_BYTES },
  ]);
});

test("AbortSignal cancels revealOneLayer midway and stops writing further chunks", async () => {
  const original = deterministicBytes(40, 0xabcdef);
  const file = buildDisguisedBytes(original, JPG_HEADER_BYTES);
  const counted = countedSource(
    createUint8ArraySource(file, "cancelled-reveal.bin.jpg"),
  );

  const inspection = await inspectLegacyV1(counted.source);
  assert.equal(inspection.ok, true);
  const readsBeforeReveal = counted.reads.length;

  const controller = new AbortController();
  const chunks = [];
  const sink = {
    async write(chunk) {
      chunks.push(new Uint8Array(chunk));
      if (chunks.length === 2) {
        controller.abort();
      }
    },
  };

  await assert.rejects(
    () =>
      revealOneLayer(counted.source, inspection, sink, {
        signal: controller.signal,
        blockSize: 8,
      }),
    (err) =>
      isAbortError(err) &&
      err.name === "AbortError" &&
      err.code === "ABORTED",
  );

  assert.equal(chunks.length, 2, "no third chunk may be written after abort");
  assert.deepEqual(
    chunks.map((chunk) => chunk.length),
    [4, 8],
  );
  assert.equal(
    Buffer.concat(chunks).equals(Buffer.from(original.subarray(0, 12))),
    true,
  );
  assert.deepEqual(
    counted.reads.slice(readsBeforeReveal),
    [
      { offset: file.length - 4, length: 4 },
      { offset: 40, length: 4 },
      { offset: 4, length: 8 },
    ],
    "no further range reads after cancellation",
  );
});

const REPO_ROOT = path.resolve(MODULE_DIR, "../../..");
const GOLDEN_ROOT = path.join(
  REPO_ROOT,
  "android/app/src/test/resources/golden/windows-v1.4.2",
);
const THREE_JPG_SOURCE_PATH = path.join(
  GOLDEN_ROOT,
  "sources/cases/02-three-jpg/three.bin",
);
const THREE_JPG_GOLDEN_PATH = path.join(
  GOLDEN_ROOT,
  "outputs/cases/02-three-jpg/three.bin.jpg",
);
const THREE_JPG_SOURCE_SHA256 =
  "ae4b3280e56e2faf83f414a6e3dabe9d5fbe18976544c05fed121accb85b53fc";
const THREE_JPG_GOLDEN_SHA256 =
  "ef1536f30e47fa4f1926ec98718db07c3092070ddc422ff39378003439070431";
const NESTED_GOLDEN_PATH = path.join(
  GOLDEN_ROOT,
  "outputs/cases/10-nested/nested.bin.jpg.exe",
);
const NESTED_INTERMEDIATE_PATH = path.join(
  GOLDEN_ROOT,
  "outputs/cases/10-nested/nested.bin.jpg",
);
const NESTED_INNER_PATH = path.join(
  GOLDEN_ROOT,
  "sources/cases/10-nested/nested.bin",
);
const NESTED_GOLDEN_SHA256 =
  "faf7cbd3f8fc770f701c044bbc02bb7bda0f7b33796dfffe855f1efa6deffcf2";
const NESTED_INTERMEDIATE_SHA256 =
  "5cf2a4deb0697a6629abfe1216574c97f6e88ba2b6377956c89b42f2f87cb38a";
const NESTED_INNER_SHA256 =
  "d67c656e01756650d77717b0839985a056ec28ffe174601d690fc407a2ceffca";

function loadThreeJpgFixture() {
  const original = new Uint8Array(fs.readFileSync(THREE_JPG_SOURCE_PATH));
  const disguised = new Uint8Array(fs.readFileSync(THREE_JPG_GOLDEN_PATH));
  assert.equal(original.byteLength, 3, "02-three-jpg plain source must be 3 B");
  assert.equal(disguised.byteLength, 11, "02-three-jpg disguised fixture must be 11 B");
  assert.equal(cryptoHash(original), THREE_JPG_SOURCE_SHA256);
  assert.equal(cryptoHash(disguised), THREE_JPG_GOLDEN_SHA256);
  return { original, disguised };
}

function loadNestedFixture() {
  const golden = new Uint8Array(fs.readFileSync(NESTED_GOLDEN_PATH));
  const intermediate = new Uint8Array(fs.readFileSync(NESTED_INTERMEDIATE_PATH));
  const inner = new Uint8Array(fs.readFileSync(NESTED_INNER_PATH));
  assert.equal(golden.byteLength, 4236, "10-nested golden must be 4236 B");
  assert.equal(intermediate.byteLength, 4104, "10-nested intermediate must be 4104 B");
  assert.equal(inner.byteLength, 4096, "10-nested inner source must be 4096 B");
  assert.equal(cryptoHash(golden), NESTED_GOLDEN_SHA256);
  assert.equal(cryptoHash(intermediate), NESTED_INTERMEDIATE_SHA256);
  assert.equal(cryptoHash(inner), NESTED_INNER_SHA256);
  return { golden, intermediate, inner };
}

function createMockDiskFile(
  bytes,
  name,
  { expectedLength = null, expectedSha256 = null } = {},
) {
  const initial = Uint8Array.from(bytes);
  const initialSha256 = cryptoHash(initial);
  const expectedBytes = expectedLength === null ? initial.byteLength : expectedLength;
  const expectedDigest = expectedSha256 === null ? initialSha256 : expectedSha256;
  const disk = {
    bytes: Uint8Array.from(bytes),
    initial,
    initialSha256,
    expectedBytes,
    expectedDigest,
    reads: [],
    source: null,
  };
  disk.source = {
    size: disk.bytes.byteLength,
    name,
    async readRange(offset, length) {
      if (
        !Number.isSafeInteger(offset) ||
        !Number.isSafeInteger(length) ||
        offset < 0 ||
        length < 0 ||
        offset + length > disk.bytes.byteLength
      ) {
        throw new RangeError(
          `Mock disk read out of bounds: offset=${offset} length=${length} size=${disk.bytes.byteLength}`,
        );
      }
      disk.reads.push({ offset, length });
      return disk.bytes.slice(offset, offset + length);
    },
  };
  disk.assertIntact = (label) => {
    assert.equal(
      disk.bytes.byteLength,
      expectedBytes,
      `${label}: mock disk source must remain ${expectedBytes} B`,
    );
    assert.equal(
      Buffer.from(disk.bytes).equals(Buffer.from(initial)),
      true,
      `${label}: mock disk source bytes must remain unchanged`,
    );
    assert.equal(
      cryptoHash(disk.bytes),
      expectedDigest,
      `${label}: mock disk source SHA-256 must remain unchanged`,
    );
  };
  return disk;
}

async function inspectThreeJpg(disk) {
  const inspection = await inspectLegacyV1(disk.source);
  assert.equal(inspection.ok, true);
  assert.equal(inspection.fileSize, 11);
  assert.equal(inspection.maskLength, 4);
  assert.equal(inspection.originalLength, 3);
  assert.equal(inspection.savedHeadLength, 3);
  assert.equal(inspection.tailStart, 4);
  assert.equal(inspection.confidence, "KNOWN_MASK");
  assert.equal(inspection.recognizedMask, "JPG");
  return inspection;
}

function makeOversizedInspection(inspection) {
  const originalLength = MAX_BLOB_FALLBACK_BYTES + 1;
  return {
    ...inspection,
    fileSize: originalLength + inspection.maskLength + 4,
    originalLength,
    savedHeadLength: inspection.maskLength,
    tailStart: originalLength,
  };
}

function createSourceHandleProbe({
  name = "three.bin.jpg",
  isSameEntry = () => false,
  includeIsSameEntry = true,
} = {}) {
  const handle = { name };
  if (includeIsSameEntry) {
    handle.isSameEntry = (candidate) =>
      typeof isSameEntry === "function" ? isSameEntry(candidate) : isSameEntry;
  }
  return handle;
}

function assertDirEntryBytes(dir, entryName, expectedBytes, expectedSha256, label) {
  const entry = dir.getEntry(entryName);
  assert.ok(entry, `${label}: directory entry "${entryName}" must exist`);
  assert.equal(entry.kind, "file", `${label}: "${entryName}" must be a file`);
  assert.equal(
    entry.bytes.byteLength,
    expectedBytes.byteLength,
    `${label}: "${entryName}" length must match`,
  );
  assert.equal(
    Buffer.from(entry.bytes).equals(Buffer.from(expectedBytes)),
    true,
    `${label}: "${entryName}" bytes must match`,
  );
  assert.equal(
    cryptoHash(entry.bytes),
    expectedSha256,
    `${label}: "${entryName}" SHA-256 must match`,
  );
}

function assertDirEntry0Bytes(dir, entryName, label) {
  assertDirEntryBytes(
    dir,
    entryName,
    new Uint8Array(0),
    cryptoHash(new Uint8Array(0)),
    label,
  );
}

function assertDirEntryAbsent(dir, entryName, label) {
  assert.equal(
    dir.hasEntry(entryName),
    false,
    `${label}: directory entry "${entryName}" must not exist`,
  );
}

function assertNoTargetCreationOrMutation(counters, label) {
  assert.equal(
    counters.createTrueCalls,
    0,
    `${label}: getFileHandle({ create: true }) must not be called`,
  );
  assert.equal(
    counters.createWritableCalls,
    0,
    `${label}: createWritable must not be called`,
  );
  assert.equal(counters.writeCalls, 0, `${label}: writable.write must not be called`);
  assert.equal(counters.closeCalls, 0, `${label}: writable.close must not be called`);
  assert.equal(counters.abortCalls, 0, `${label}: writable.abort must not be called`);
  assert.equal(
    counters.removeEntryCalls,
    0,
    `${label}: removeEntry must not be called`,
  );
}

async function assertBlobFileIntact(file, expectedLength, expectedSha256, label) {
  assert.equal(
    file.size,
    expectedLength,
    `${label}: source File size must remain ${expectedLength} B`,
  );
  const bytes = new Uint8Array(await file.arrayBuffer());
  assert.equal(
    bytes.byteLength,
    expectedLength,
    `${label}: source File byte length must remain ${expectedLength} B`,
  );
  assert.equal(
    cryptoHash(bytes),
    expectedSha256,
    `${label}: source File SHA-256 must remain unchanged`,
  );
}

function assertNoFalseCleanupClaims(text, label) {
  const forbiddenPatterns = [
    /未创建文件/,
    /未保留不完整输出/,
    /已自动清理/,
    /自动清理/,
    /清理完成/,
    /no file was created/i,
    /no partial file left/i,
    /cleaned up/i,
    /targetState:\s*not_created/i,
    /was removed/i,
    /successfully removed/i,
    /removed successfully/i,
  ];
  for (const pattern of forbiddenPatterns) {
    assert.equal(
      pattern.test(text),
      false,
      `${label}: rendered UI must not contain false cleanup claim ${pattern}`,
    );
  }
}

function assertPossibleLeftoverBilingual(zh, en, label) {
  assert.equal(zh.lang, "zh-CN", `${label}: zh-CN language`);
  assert.equal(en.lang, "en", `${label}: en language`);
  assert.match(
    zh.visibleText,
    /可能遗留 0 B 或不完整文件/,
    `${label}: zh-CN must warn about possible 0 B/incomplete leftover`,
  );
  assert.match(
    zh.visibleText,
    /请手动检查保存位置/,
    `${label}: zh-CN must tell user to inspect save location manually`,
  );
  assert.match(
    en.visibleText,
    /0 B or incomplete file may remain/i,
    `${label}: en must warn about possible 0 B/incomplete leftover`,
  );
  assert.match(
    en.visibleText,
    /inspect the save location manually/i,
    `${label}: en must tell user to inspect save location manually`,
  );
  assert.equal(
    /not_created|未创建新目标文件|no file was created|was not created/i.test(zh.visibleText),
    false,
    `${label}: zh-CN must never claim not_created for an unconfirmed creation`,
  );
  assert.equal(
    /not_created|no file was created|was not created/i.test(en.visibleText),
    false,
    `${label}: en must never claim not_created for an unconfirmed creation`,
  );
  assert.equal(
    /你在选择保存位置时取消|Cancelled in the save picker|before any target file was created/i.test(
      `${zh.visibleText}\n${en.visibleText}`,
    ),
    false,
    `${label}: must never claim picker cancellation when creation was requested`,
  );
  assertNoFalseCleanupClaims(zh.visibleText, `${label}-zh-CN`);
  assertNoFalseCleanupClaims(en.visibleText, `${label}-en`);
}

const DANGEROUS_FSA_APIS = Object.freeze([
  "showSaveFilePicker",
  "showDirectoryPicker",
  "getFileHandle",
  "createWritable",
  "removeEntry",
]);

function assertNoDangerousFsaCalls({ dir = null, stats = null } = {}, label) {
  if (stats) {
    assert.equal(
      stats.showDirectoryPickerCalls,
      0,
      `${label}: showDirectoryPicker calls must be 0`,
    );
    assert.equal(
      stats.showSaveFilePickerCalls,
      0,
      `${label}: showSaveFilePicker calls must be 0`,
    );
    assert.equal(
      stats.trapTruncatedSource,
      false,
      `${label}: pre-truncating trap must never mutate the source`,
    );
    assert.deepEqual(
      stats.directoryPickerOptions,
      [],
      `${label}: directory picker must never receive options`,
    );
    assert.deepEqual(
      stats.saveFilePickerOptions,
      [],
      `${label}: save file picker must never receive options`,
    );
  }
  if (dir) {
    assert.deepEqual(
      dir.counters.getFileHandleCalls,
      [],
      `${label}: getFileHandle must have 0 calls`,
    );
    assert.equal(dir.counters.probeCalls, 0, `${label}: getFileHandle({create:false}) must be 0`);
    assert.equal(dir.counters.createTrueCalls, 0, `${label}: getFileHandle({create:true}) must be 0`);
    assert.equal(dir.counters.isSameEntryCalls, 0, `${label}: isSameEntry must be 0`);
    assert.equal(dir.counters.createWritableCalls, 0, `${label}: createWritable must be 0`);
    assert.equal(dir.counters.writeCalls, 0, `${label}: writable.write must be 0`);
    assert.equal(dir.counters.closeCalls, 0, `${label}: writable.close must be 0`);
    assert.equal(dir.counters.abortCalls, 0, `${label}: writable.abort must be 0`);
    assert.equal(dir.counters.removeEntryCalls, 0, `${label}: removeEntry must be 0`);
  }
}

function assertSourceTextHasZeroDangerousApis(sourceText, label) {
  for (const api of DANGEROUS_FSA_APIS) {
    assert.equal(
      new RegExp(`\\b${api}\\b`).test(sourceText),
      false,
      `${label}: must contain zero occurrences of ${api}`,
    );
  }
}

function assertNoWritableAbortClaim(text, label) {
  for (const pattern of [/已中止写入流/, /write stream was aborted/i, /\baborted\b/i]) {
    assert.equal(
      pattern.test(text),
      false,
      `${label}: rendered UI must not claim a writable stream was aborted (${pattern})`,
    );
  }
}

const FOUR_MOV_SOURCE_PATH = path.join(
  GOLDEN_ROOT,
  "sources/cases/03-four-mov/four.bin",
);
const FOUR_MOV_GOLDEN_PATH = path.join(
  GOLDEN_ROOT,
  "outputs/cases/03-four-mov/four.bin.mov",
);
const FOUR_MOV_SOURCE_SHA256 =
  "054edec1d0211f624fed0cbca9d4f9400b0e491c43742af2c5b0abebf0c990d8";
const FOUR_MOV_GOLDEN_SHA256 =
  "f380b4b9c774a228fe4be473f095d6868156ba446b948f07cfe947a195b259bf";

function loadFourMovFixture() {
  const original = new Uint8Array(fs.readFileSync(FOUR_MOV_SOURCE_PATH));
  const disguised = new Uint8Array(fs.readFileSync(FOUR_MOV_GOLDEN_PATH));
  assert.equal(original.byteLength, 4, "03-four-mov plain source must be 4 B");
  assert.equal(disguised.byteLength, 12, "03-four-mov disguised fixture must be 12 B");
  assert.equal(cryptoHash(original), FOUR_MOV_SOURCE_SHA256);
  assert.equal(cryptoHash(disguised), FOUR_MOV_GOLDEN_SHA256);
  return { original, disguised };
}

function createDeferred() {
  let release;
  const promise = new Promise((resolve) => {
    release = resolve;
  });
  return { promise, release };
}

function createBarrier(count) {
  let arrived = 0;
  const waiters = [];
  return {
    arrive() {
      arrived += 1;
      if (arrived >= count) {
        for (const resolve of waiters.splice(0)) {
          resolve();
        }
      }
    },
    wait() {
      if (arrived >= count) {
        return Promise.resolve();
      }
      return new Promise((resolve) => {
        waiters.push(resolve);
      });
    },
  };
}

/**
 * Reproduces the retired R4 directory-write pattern exactly as audited in R4:
 * non-atomic `getFileHandle(name, { create: false })` probe followed by a separate
 * `getFileHandle(name, { create: true })` call, then `createWritable()` and a by-name
 * `removeEntry(targetName)` cleanup on failure/cancellation. This helper is ONLY used to
 * preserve independent old-candidate failure evidence; the R5 production path never calls it.
 */
async function legacyDirectorySave({
  dir,
  targetName,
  bytes,
  hooks = {},
  signal = null,
}) {
  let existed = false;
  try {
    await dir.handle.getFileHandle(targetName, { create: false });
    existed = true;
  } catch (err) {
    if (!err || err.name !== "NotFoundError") {
      throw err;
    }
  }
  if (existed) {
    const existsErr = new Error(`TARGET_ALREADY_EXISTS: ${targetName}`);
    existsErr.code = SAVE_ERROR_CODE.TARGET_ALREADY_EXISTS;
    throw existsErr;
  }
  if (hooks.afterProbe) {
    await hooks.afterProbe({ dir, targetName });
  }

  let targetHandle = null;
  let writable = null;
  let created = false;
  try {
    targetHandle = await dir.handle.getFileHandle(targetName, { create: true });
    created = true;
    if (hooks.afterCreate) {
      await hooks.afterCreate({ dir, targetName, targetHandle });
    }
    if (signal && signal.aborted) {
      throw createAbortError("legacy cancel after create");
    }
    writable = hooks.openWritable
      ? await hooks.openWritable({ targetHandle, dir, targetName })
      : await targetHandle.createWritable();
    if (hooks.afterOpen) {
      await hooks.afterOpen({ writable, dir, targetName });
    }
    if (signal && signal.aborted) {
      throw createAbortError("legacy cancel before write");
    }
    await writable.write(bytes);
    if (hooks.afterWrite) {
      await hooks.afterWrite({ writable, dir, targetName });
    }
    if (signal && signal.aborted) {
      throw createAbortError("legacy cancel before close");
    }
    await writable.close();
    return { ok: true, targetName, bytesWritten: bytes.byteLength };
  } catch (err) {
    let abortError = null;
    let removeError = null;
    if (writable) {
      try {
        await writable.abort();
      } catch (abortErr) {
        abortError = abortErr && abortErr.message ? abortErr.message : String(abortErr);
      }
    }
    if (hooks.beforeCleanup) {
      await hooks.beforeCleanup({ dir, targetName, err });
    }
    if (created) {
      // Retired R4 bug: deletion by name with no ownership proof.
      try {
        await dir.handle.removeEntry(targetName);
      } catch (removeErr) {
        removeError = removeErr && removeErr.message ? removeErr.message : String(removeErr);
      }
    }
    const cleanupError =
      [
        abortError ? `abort: ${abortError}` : null,
        removeError ? `remove: ${removeError}` : null,
      ]
        .filter(Boolean)
        .join("; ") || null;
    err.cleanup = {
      abortError,
      removeError,
      cleanupError,
      removalConfirmed: created && removeError === null,
    };
    throw err;
  }
}

async function waitForUiPhase(ui, expectedPhase, label, timeoutMs = 3000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (ui.readPanels().phase === expectedPhase) {
      return ui.readPanels();
    }
    await new Promise((resolve) => setTimeout(resolve, 2));
  }
  throw new Error(`Timed out waiting for UI phase "${expectedPhase}" (${label})`);
}

async function withPatchedSaveReveal(impl, fn) {
  const original = ExecutionBridge.prototype.saveReveal;
  ExecutionBridge.prototype.saveReveal = impl;
  try {
    return await fn();
  } finally {
    ExecutionBridge.prototype.saveReveal = original;
  }
}

function createSliceThrowingFile({ bytes, name, failOnSliceCall }) {
  let sliceCalls = 0;
  return {
    name,
    size: bytes.byteLength,
    slice(start, end) {
      sliceCalls += 1;
      const call = sliceCalls;
      const chunk = bytes.slice(start, end);
      return {
        async arrayBuffer() {
          if (failOnSliceCall({ call, start, end })) {
            throw createAbortError("lower-layer read aborted unexpectedly");
          }
          return chunk.buffer.slice(chunk.byteOffset, chunk.byteOffset + chunk.byteLength);
        },
      };
    },
    get sliceCalls() {
      return sliceCalls;
    },
  };
}

// P1-02-SAVE-01 (R5): same-source sourceHandle is only reported as capability metadata; R5
// never touches a target filesystem handle, so the source and any seeded directory entries
// remain byte-for-byte intact while the bounded Blob download delivers the 3 B output.
test("P1-02-SAVE-01 (R5): same-source sourceHandle stays on bounded Blob and never calls dangerous filesystem APIs", async () => {
  const { original, disguised } = loadThreeJpgFixture();
  const disk = createMockDiskFile(disguised, "three.bin.jpg", {
    expectedLength: 11,
    expectedSha256: THREE_JPG_GOLDEN_SHA256,
  });
  const inspection = await inspectThreeJpg(disk);
  const existingBytes = deterministicBytes(12, 0x4242);
  const existingSha = cryptoHash(existingBytes);
  const dir = createMockDirectory({
    initialEntries: {
      "same-source-output.jpg": disguised,
      "shared.bin": existingBytes,
    },
  });
  const sourceHandle = createSourceHandleProbe({
    name: "three.bin.jpg",
    isSameEntry: () => true,
  });
  const { env, stats } = createDirectorySaveEnv({
    dir,
    sourceDisk: disk,
    includeDirectoryPicker: true,
    includeSaveFileTrap: true,
    isSecureContext: true,
  });
  const downloads = [];

  const result = await pickAndSaveReveal({
    source: disk.source,
    sourceHandle,
    inspection,
    suggestedName: "same-source-output.jpg",
    env,
    onTriggerDownload(blob, filename) {
      downloads.push({ blob, filename });
    },
  });

  assert.equal(result.ok, true);
  assert.equal(result.outcome, "download-initiated");
  assert.equal(result.mode, "blob-download-bounded");
  assert.equal(result.deliveryStatus, SAVE_DELIVERY_STATUS.DOWNLOAD_INITIATED);
  assert.equal(result.targetState, SAVE_TARGET_STATE.DOWNLOAD_INITIATED);
  assert.equal(result.cleanupVerified, true);
  assert.equal(result.cleanedUp, true);
  assert.equal(result.creationRequested, false);
  assert.equal(result.creationConfirmed, false);
  assert.equal(result.writableOpened, false);
  assert.equal(result.abortCompleted, false);
  assert.equal(result.removalConfirmed, false);
  assert.equal(result.abortError, null);
  assert.equal(result.removeError, null);
  assert.equal(result.cleanupError, null);
  assert.equal(result.targetName, "same-source-output.jpg");
  assert.equal(result.outputName, "same-source-output.jpg");
  assert.equal(result.nameSource, "browser-managed");
  assert.equal(result.bytesWritten, 3);
  assert.equal(result.outputSha256, THREE_JPG_SOURCE_SHA256);
  assert.equal(result.downgradedFromStreaming, false);
  assert.equal(result.streamingDisabledReason, STREAMING_DISABLED_REASON);
  assert.equal("directoryName" in result, false);

  assert.equal(downloads.length, 1);
  assert.equal(downloads[0].filename, "same-source-output.jpg");
  assert.equal(downloads[0].blob.size, 3);
  const downloaded = new Uint8Array(await downloads[0].blob.arrayBuffer());
  assert.equal(Buffer.from(downloaded).equals(Buffer.from(original)), true);
  assert.equal(cryptoHash(downloaded), THREE_JPG_SOURCE_SHA256);

  assertNoDangerousFsaCalls({ dir, stats }, "same-source-r5");
  assert.equal(stats.showSaveFilePickerCalls, 0);
  assert.equal(stats.trapTruncatedSource, false);
  assert.equal(dir.getEntryCount(), 2);
  assertDirEntryBytes(
    dir,
    "same-source-output.jpg",
    disguised,
    THREE_JPG_GOLDEN_SHA256,
    "same-source-r5-existing-source-name",
  );
  assertDirEntryBytes(dir, "shared.bin", existingBytes, existingSha, "same-source-r5-existing");
  disk.assertIntact("same-source-r5");

  const resolved = resolveEffectiveSaveMode({
    capabilities: detectSaveCapabilities(env),
    sourceHandle,
    originalLength: 3,
  });
  assert.equal(resolved.mode, "blob-download-bounded");
  assert.equal(resolved.sourceHandleStatus, "verifiable");
  assert.equal(resolved.reason, "bounded-blob-only");
  assertNoDangerousFsaCalls({ dir, stats }, "same-source-r5-mode");
  disk.assertIntact("same-source-r5-mode");
});

test("P1-02-SAVE-02 (R5): bounded Blob cancellation discards in-memory chunks with not_created metadata and zero filesystem calls", async () => {
  const { disguised } = loadThreeJpgFixture();

  // Abort during reveal (onProgress fires right after the restored-head write).
  {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const dir = createMockDirectory();
    const { env, stats } = createDirectorySaveEnv({ dir, sourceDisk: disk });
    const controller = new AbortController();
    let downloadCalls = 0;

    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: disk.source,
          sourceHandle: createSourceHandleProbe({ isSameEntry: () => false }),
          inspection,
          suggestedName: "save-cancel-output.jpg",
          signal: controller.signal,
          env,
          onProgress(progress) {
            if (progress.phase === "restore-head") {
              controller.abort();
            }
          },
          onTriggerDownload() {
            downloadCalls += 1;
          },
        }),
      (err) =>
        isAbortError(err) &&
        err.name === "AbortError" &&
        err.code === "ABORTED" &&
        err.outcome === "cancelled" &&
        err.cancelKind === "user-cancel" &&
        err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
        err.cleanupVerified === true &&
        err.cleanedUp === true &&
        err.cleanupError === null &&
        err.abortError === null &&
        err.removeError === null &&
        err.noTargetCreated === true &&
        err.creationRequested === false &&
        err.creationConfirmed === false &&
        err.writableOpened === false &&
        err.abortCompleted === false &&
        err.removalConfirmed === false &&
        err.targetName === "save-cancel-output.jpg" &&
        /Reveal cancelled; in-memory chunks discarded/.test(err.message),
    );

    assert.equal(downloadCalls, 0);
    assertNoDangerousFsaCalls({ dir, stats }, "bounded-cancel-progress");
    assert.equal(dir.getEntryCount(), 0);
    disk.assertIntact("bounded-cancel-progress");
  }

  // Abort after reveal resolves but before the Blob download is initiated.
  {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const dir = createMockDirectory();
    const { env, stats } = createDirectorySaveEnv({ dir, sourceDisk: disk });
    const controller = new AbortController();
    let downloadCalls = 0;

    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: disk.source,
          inspection,
          suggestedName: "save-cancel-after-reveal.bin",
          signal: controller.signal,
          env,
          async revealOneLayer(_source, _inspection, sink) {
            await sink.write(new Uint8Array([0x41, 0x42, 0x43]));
            controller.abort();
            return { bytesWritten: 3, outputSha256: THREE_JPG_SOURCE_SHA256 };
          },
          onTriggerDownload() {
            downloadCalls += 1;
          },
        }),
      (err) =>
        isAbortError(err) &&
        err.name === "AbortError" &&
        err.code === "ABORTED" &&
        err.outcome === "cancelled" &&
        err.cancelKind === "user-cancel" &&
        err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
        err.cleanupVerified === true &&
        err.cleanedUp === true &&
        err.cleanupError === null &&
        err.noTargetCreated === true &&
        err.creationRequested === false &&
        err.writableOpened === false &&
        err.abortCompleted === false,
    );

    assert.equal(downloadCalls, 0);
    assertNoDangerousFsaCalls({ dir, stats }, "bounded-cancel-after-reveal");
    assert.equal(dir.getEntryCount(), 0);
    disk.assertIntact("bounded-cancel-after-reveal");
  }
});

test("P1-02-SAVE-01 (R5): bounded Blob rejects originalLength > 256 MiB and buffered overflow before reveal/download", async () => {
  assert.equal(MAX_BLOB_FALLBACK_BYTES, CORE_MAX_BLOB_FALLBACK_BYTES);
  assert.equal(MAX_BLOB_FALLBACK_BYTES, 268435456);

  let saveTrapCalls = 0;
  let dirTrapCalls = 0;
  const dir = createMockDirectory();
  const env = {
    isSecureContext: true,
    async showSaveFilePicker() {
      saveTrapCalls += 1;
      throw new Error("showSaveFilePicker trap must never be called");
    },
    async showDirectoryPicker() {
      dirTrapCalls += 1;
      throw new Error("showDirectoryPicker trap must never be called");
    },
  };

  const caps = detectSaveCapabilities(env);
  assert.equal(caps.supportsStreamingSave, false);
  assert.equal(caps.supportsDirectoryStream, false);
  assert.equal(caps.mode, "blob-download-bounded");
  assert.equal(caps.streamingDisabledReason, STREAMING_DISABLED_REASON);
  assert.equal(caps.streamingDisabledReason, "no-atomic-exclusive-create");
  assert.equal(caps.maxBlobFallbackBytes, MAX_BLOB_FALLBACK_BYTES);

  const oversizedOriginalLength = MAX_BLOB_FALLBACK_BYTES + 1;
  let revealCalls = 0;
  let downloadCalls = 0;
  const inspection = {
    ok: true,
    fileSize: oversizedOriginalLength + 8,
    maskLength: 4,
    originalLength: oversizedOriginalLength,
    savedHeadLength: 4,
    tailStart: oversizedOriginalLength,
    confidence: "KNOWN_MASK",
    recognizedMask: "JPG",
    suggestedOutputName: "too-large-output",
  };

  await assert.rejects(
    () =>
      pickAndSaveReveal({
        source: {
          size: inspection.fileSize,
          name: "too-large-input.jpg",
          async readRange() {
            throw new Error("oversized output must be rejected before reading");
          },
        },
        inspection,
        suggestedName: "too-large-output.jpg",
        env,
        async revealOneLayer() {
          revealCalls += 1;
          return { bytesWritten: 0, outputSha256: "" };
        },
        onTriggerDownload() {
          downloadCalls += 1;
        },
      }),
    (err) =>
      err instanceof LegacyV1Error &&
      err.code === SAVE_ERROR_CODE.EXCEEDS_BLOB_FALLBACK_LIMIT &&
      err.messageKey === "errorCodes.EXCEEDS_BLOB_FALLBACK_LIMIT" &&
      err.reason === "bounded-blob-only" &&
      err.outcome === "error" &&
      err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
      err.cleanupVerified === true &&
      err.cleanedUp === true &&
      err.cleanupError === null &&
      err.noTargetCreated === true &&
      err.creationRequested === false &&
      err.creationConfirmed === false &&
      err.writableOpened === false &&
      err.abortCompleted === false &&
      err.removalConfirmed === false &&
      err.details &&
      err.details.originalLength === oversizedOriginalLength &&
      err.details.maxBlobFallbackBytes === MAX_BLOB_FALLBACK_BYTES &&
      err.details.reason === "bounded-blob-only" &&
      err.details.streamingDisabledReason === "no-atomic-exclusive-create" &&
      err.details.downgradedFromStreaming === false &&
      err.details.sourceHandleStatus === "missing",
  );

  assert.equal(revealCalls, 0);
  assert.equal(downloadCalls, 0);
  assert.equal(saveTrapCalls, 0);
  assert.equal(dirTrapCalls, 0);
  assert.equal(dir.getEntryCount(), 0);
  assertNoDangerousFsaCalls({ dir }, "over-limit-precheck");

  // Sink-level overflow guard: even if reveal emits more bytes than the configured cap,
  // buffering stops immediately with EXCEEDS_BLOB_FALLBACK_LIMIT.
  {
    const disk = createMockDiskFile(loadThreeJpgFixture().disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const smallInspection = await inspectThreeJpg(disk);
    let smallDownloadCalls = 0;
    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: disk.source,
          inspection: smallInspection,
          suggestedName: "overflow.bin",
          env,
          maxBlobFallbackBytes: 4,
          async revealOneLayer(_source, _inspection, sink) {
            await sink.write(new Uint8Array([1, 2, 3, 4, 5]));
            return { bytesWritten: 5, outputSha256: "x" };
          },
          onTriggerDownload() {
            smallDownloadCalls += 1;
          },
        }),
      (err) =>
        err instanceof LegacyV1Error &&
        err.code === SAVE_ERROR_CODE.EXCEEDS_BLOB_FALLBACK_LIMIT &&
        err.outcome === "error" &&
        err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
        err.cleanupVerified === true &&
        err.noTargetCreated === true &&
        err.details &&
        err.details.bufferedBytes === 5 &&
        err.details.maxBlobFallbackBytes === 4,
    );
    assert.equal(smallDownloadCalls, 0);
    assertNoDangerousFsaCalls({ dir }, "over-limit-buffer");
    disk.assertIntact("over-limit-buffer");
  }
});

test("P1-02-SAVE-01 (R5): all capability/handle combinations stay on bounded Blob and never call dangerous filesystem APIs", async () => {
  assert.equal(SAVE_ERROR_CODE.SAME_SOURCE_TARGET, "SAME_SOURCE_TARGET");
  assert.equal(SAVE_ERROR_CODE.SAME_SOURCE_UNVERIFIABLE, "SAME_SOURCE_UNVERIFIABLE");
  assert.equal(SAVE_ERROR_CODE.EXCEEDS_BLOB_FALLBACK_LIMIT, "EXCEEDS_BLOB_FALLBACK_LIMIT");
  assert.equal(SAVE_ERROR_CODE.DOWNLOAD_BLOCKED, "DOWNLOAD_BLOCKED");
  assert.equal(SAVE_ERROR_CODE.WRITE_ERROR, "WRITE_ERROR");
  assert.equal(SAVE_ERROR_CODE.TARGET_ALREADY_EXISTS, "TARGET_ALREADY_EXISTS");
  assert.equal(SAVE_ERROR_CODE.TARGET_CHECK_FAILED, "TARGET_CHECK_FAILED");
  assert.equal(SAVE_ERROR_CODE.INVALID_TARGET_NAME, "INVALID_TARGET_NAME");
  assert.equal(SAVE_DELIVERY_STATUS.SAVED_TO_HANDLE, "saved-to-handle");
  assert.equal(SAVE_DELIVERY_STATUS.DOWNLOAD_INITIATED, "download-initiated");
  assert.equal(SAVE_TARGET_STATE.NOT_CREATED, "not_created");
  assert.equal(SAVE_TARGET_STATE.CREATED_AND_REMOVED, "created_and_removed");
  assert.equal(SAVE_TARGET_STATE.POSSIBLE_LEFTOVER, "possible_leftover");
  assert.equal(SAVE_TARGET_STATE.WRITTEN_COMPLETE, "written_complete");
  assert.equal(SAVE_TARGET_STATE.DOWNLOAD_INITIATED, "download_initiated");
  assert.equal(STREAMING_DISABLED_REASON, "no-atomic-exclusive-create");

  assert.equal(validateTargetFileName("three-restored.bin").ok, true);
  for (const invalid of ["", ".", "..", "a/b", "a\\b", "bad\u0000name", "bad\nname"]) {
    assert.equal(
      validateTargetFileName(invalid).ok,
      false,
      `target name ${JSON.stringify(invalid)} must be rejected`,
    );
  }

  assert.equal(hasVerifiableSourceHandle({ isSameEntry() {} }), true);
  assert.equal(hasVerifiableSourceHandle({}), false);
  assert.equal(hasVerifiableSourceHandle(null), false);
  assert.equal(hasVerifiableSourceHandle(undefined), false);

  const capabilityEnvs = [
    { isSecureContext: true, showDirectoryPicker() {} },
    { isSecureContext: true, showDirectoryPicker() {}, showSaveFilePicker() {} },
    { isSecureContext: false, showDirectoryPicker() {} },
    { isSecureContext: true },
    {},
  ];
  for (const env of capabilityEnvs) {
    const caps = detectSaveCapabilities(env);
    assert.equal(caps.mode, "blob-download-bounded");
    assert.equal(caps.supportsStreamingSave, false);
    assert.equal(caps.supportsDirectoryStream, false);
    assert.equal(caps.streamingDisabledReason, "no-atomic-exclusive-create");
    assert.equal(caps.maxBlobFallbackBytes, MAX_BLOB_FALLBACK_BYTES);
  }

  let isSameEntryCalls = 0;
  const verifiableHandle = {
    name: "three.bin.jpg",
    isSameEntry() {
      isSameEntryCalls += 1;
      return false;
    },
  };
  const handleCases = [
    { label: "null-handle", sourceHandle: null, expectedStatus: "missing" },
    { label: "undefined-handle", sourceHandle: undefined, expectedStatus: "missing" },
    {
      label: "no-method-handle",
      sourceHandle: { name: "no-method" },
      expectedStatus: "missing-is-same-entry",
    },
    { label: "verifiable-handle", sourceHandle: verifiableHandle, expectedStatus: "verifiable" },
  ];
  const forgedCapabilities = [
    detectSaveCapabilities({ isSecureContext: true, showDirectoryPicker() {} }),
    {
      supportsStreamingSave: true,
      supportsDirectoryStream: true,
      maxBlobFallbackBytes: MAX_BLOB_FALLBACK_BYTES,
    },
    detectSaveCapabilities({ isSecureContext: false }),
  ];
  for (const capabilities of forgedCapabilities) {
    for (const handleCase of handleCases) {
      const resolved = resolveEffectiveSaveMode({
        capabilities,
        sourceHandle: handleCase.sourceHandle,
        originalLength: 3,
      });
      assert.equal(resolved.mode, "blob-download-bounded", handleCase.label);
      assert.equal(resolved.supportsStreamingSave, false, handleCase.label);
      assert.equal(resolved.supportsDirectoryStream, false, handleCase.label);
      assert.equal(resolved.browserSupportsStreaming, false, handleCase.label);
      assert.equal(resolved.browserSupportsDirectoryStream, false, handleCase.label);
      assert.equal(resolved.streamingDisabledReason, "no-atomic-exclusive-create", handleCase.label);
      assert.equal(resolved.downgradedFromStreaming, false, handleCase.label);
      assert.equal(resolved.reason, "bounded-blob-only", handleCase.label);
      assert.equal(resolved.canSave, true, handleCase.label);
      assert.equal(resolved.exceedsBlobFallbackLimit, false, handleCase.label);
      assert.equal(resolved.maxBlobFallbackBytes, MAX_BLOB_FALLBACK_BYTES, handleCase.label);
      assert.equal(resolved.sourceHandleStatus, handleCase.expectedStatus, handleCase.label);
    }
  }
  assert.equal(isSameEntryCalls, 0, "resolveEffectiveSaveMode must never invoke isSameEntry");

  const resolvedOverCap = resolveEffectiveSaveMode({
    capabilities: forgedCapabilities[0],
    sourceHandle: null,
    originalLength: MAX_BLOB_FALLBACK_BYTES + 1,
  });
  assert.equal(resolvedOverCap.mode, "blob-download-bounded");
  assert.equal(resolvedOverCap.reason, "bounded-blob-only");
  assert.equal(resolvedOverCap.exceedsBlobFallbackLimit, true);
  assert.equal(resolvedOverCap.canSave, false);

  const { original, disguised } = loadThreeJpgFixture();
  const goldenSha = cryptoHash(disguised);
  const existingOther = deterministicBytes(12, 0x7b7b);
  const existingOtherSha = cryptoHash(existingOther);
  const disk = createMockDiskFile(disguised, "three.bin.jpg", {
    expectedLength: 11,
    expectedSha256: goldenSha,
  });
  const inspection = await inspectThreeJpg(disk);

  for (const suggestedName of ["three.bin.jpg", "three-restored.bin", "existing-directory"]) {
    for (const handleCase of handleCases) {
      const dir = createMockDirectory({
        initialEntries: {
          "three.bin.jpg": disguised,
          "three-restored.bin": existingOther,
          "existing-directory": { kind: "dir" },
        },
      });
      const { env, stats } = createDirectorySaveEnv({
        dir,
        sourceDisk: disk,
        includeDirectoryPicker: true,
        includeSaveFileTrap: true,
        isSecureContext: true,
      });
      const downloads = [];
      const result = await pickAndSaveReveal({
        source: disk.source,
        sourceHandle: handleCase.sourceHandle,
        inspection,
        suggestedName,
        env,
        onTriggerDownload(blob, filename) {
          downloads.push({ blob, filename });
        },
      });
      const label = `${suggestedName}-${handleCase.label}`;
      assert.equal(result.ok, true, label);
      assert.equal(result.outcome, "download-initiated", label);
      assert.equal(result.mode, "blob-download-bounded", label);
      assert.equal(result.deliveryStatus, SAVE_DELIVERY_STATUS.DOWNLOAD_INITIATED, label);
      assert.equal(result.targetState, SAVE_TARGET_STATE.DOWNLOAD_INITIATED, label);
      assert.equal(result.cleanupVerified, true, label);
      assert.equal(result.cleanupError, null, label);
      assert.equal(result.creationRequested, false, label);
      assert.equal(result.creationConfirmed, false, label);
      assert.equal(result.writableOpened, false, label);
      assert.equal(result.bytesWritten, 3, label);
      assert.equal(result.outputSha256, THREE_JPG_SOURCE_SHA256, label);
      assert.equal(result.outputName, suggestedName, label);
      assert.equal(result.targetName, suggestedName, label);
      assert.equal(result.nameSource, "browser-managed", label);
      assert.equal(result.downgradedFromStreaming, false, label);
      assert.equal(result.streamingDisabledReason, "no-atomic-exclusive-create", label);
      assert.equal("directoryName" in result, false, label);
      assert.equal(downloads.length, 1, label);
      assert.equal(downloads[0].filename, suggestedName, label);
      const downloaded = new Uint8Array(await downloads[0].blob.arrayBuffer());
      assert.equal(Buffer.from(downloaded).equals(Buffer.from(original)), true, label);
      assertNoDangerousFsaCalls({ dir, stats }, `combination-${label}`);
      assert.equal(dir.getEntryCount(), 3, label);
      assertDirEntryBytes(dir, "three.bin.jpg", disguised, goldenSha, `combination-${label}`);
      assertDirEntryBytes(
        dir,
        "three-restored.bin",
        existingOther,
        existingOtherSha,
        `combination-${label}`,
      );
      assert.equal(dir.getEntry("existing-directory").kind, "dir", label);
      disk.assertIntact(`combination-${label}`);
    }
  }
  assert.equal(isSameEntryCalls, 0, "R5 save flow must never call sourceHandle.isSameEntry");

  // Blocked download (callback throw/false/initiated:false) preserves DOWNLOAD_BLOCKED and
  // never touches the seeded directory or source.
  for (const { label, trigger } of [
    {
      label: "combination-download-throws",
      trigger() {
        throw new Error("download blocked by test");
      },
    },
    { label: "combination-download-false", trigger: () => false },
    { label: "combination-download-initiated-false", trigger: () => ({ initiated: false }) },
  ]) {
    const dir = createMockDirectory({
      initialEntries: { "three-restored.bin": existingOther },
    });
    const { env, stats } = createDirectorySaveEnv({
      dir,
      sourceDisk: disk,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });
    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: disk.source,
          sourceHandle: verifiableHandle,
          inspection,
          suggestedName: "three-restored.bin",
          env,
          onTriggerDownload: trigger,
        }),
      (err) =>
        err instanceof LegacyV1Error &&
        err.code === SAVE_ERROR_CODE.DOWNLOAD_BLOCKED &&
        err.messageKey === "errorCodes.DOWNLOAD_BLOCKED" &&
        err.outcome === "error" &&
        err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
        err.cleanupVerified === true &&
        err.cleanedUp === true &&
        err.cleanupError === null &&
        err.noTargetCreated === true &&
        err.creationRequested === false &&
        err.writableOpened === false,
    );
    assertNoDangerousFsaCalls({ dir, stats }, label);
    assertDirEntryBytes(dir, "three-restored.bin", existingOther, existingOtherSha, label);
    disk.assertIntact(label);
  }

  // Invalid target names are rejected before reveal or download and never touch the directory.
  for (const badName of ["", ".", "..", "nested/evil.bin", "nested\\evil.bin", "bad\u0001name"]) {
    const dir = createMockDirectory({
      initialEntries: { "three-restored.bin": existingOther },
    });
    const { env, stats } = createDirectorySaveEnv({
      dir,
      sourceDisk: disk,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });
    let revealCalls = 0;
    let downloadCalls = 0;
    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: disk.source,
          inspection,
          suggestedName: badName,
          env,
          async revealOneLayer() {
            revealCalls += 1;
            return { bytesWritten: 0, outputSha256: "" };
          },
          onTriggerDownload() {
            downloadCalls += 1;
          },
        }),
      (err) =>
        err instanceof LegacyV1Error &&
        err.code === SAVE_ERROR_CODE.INVALID_TARGET_NAME &&
        err.messageKey === "errorCodes.INVALID_TARGET_NAME" &&
        err.outcome === "error" &&
        err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
        err.cleanupVerified === true &&
        err.cleanedUp === true &&
        err.noTargetCreated === true,
    );
    const label = `invalid-name-${JSON.stringify(badName)}`;
    assert.equal(revealCalls, 0, label);
    assert.equal(downloadCalls, 0, label);
    assertNoDangerousFsaCalls({ dir, stats }, label);
    assertDirEntryBytes(dir, "three-restored.bin", existingOther, existingOtherSha, label);
    disk.assertIntact(label);
  }
});

test("P1-02-SAVE-01 (R5): verifiable sourceHandle delivers bounded Blob download (never saved-to-handle) with 3 B integrity", async () => {
  const { original, disguised } = loadThreeJpgFixture();
  const disk = createMockDiskFile(disguised, "three.bin.jpg", {
    expectedLength: 11,
    expectedSha256: THREE_JPG_GOLDEN_SHA256,
  });
  const inspection = await inspectThreeJpg(disk);
  const sourceHandle = createSourceHandleProbe({
    name: "three.bin.jpg",
    isSameEntry: () => false,
  });
  const dir = createMockDirectory();
  const { env, stats } = createDirectorySaveEnv({
    dir,
    sourceDisk: disk,
    includeDirectoryPicker: true,
    includeSaveFileTrap: true,
    isSecureContext: true,
  });
  assert.equal(typeof env.showSaveFilePicker, "function");
  assert.equal(typeof env.showDirectoryPicker, "function");
  const downloads = [];

  const result = await pickAndSaveReveal({
    source: disk.source,
    sourceHandle,
    inspection,
    suggestedName: "three-restored.bin",
    env,
    onTriggerDownload(blob, filename) {
      downloads.push({ blob, filename });
    },
  });

  assert.equal(result.ok, true);
  assert.equal(result.outcome, "download-initiated");
  assert.notEqual(result.outcome, "saved");
  assert.equal(result.mode, "blob-download-bounded");
  assert.equal(result.deliveryStatus, SAVE_DELIVERY_STATUS.DOWNLOAD_INITIATED);
  assert.notEqual(result.deliveryStatus, SAVE_DELIVERY_STATUS.SAVED_TO_HANDLE);
  assert.equal(result.targetState, SAVE_TARGET_STATE.DOWNLOAD_INITIATED);
  assert.notEqual(result.targetState, SAVE_TARGET_STATE.WRITTEN_COMPLETE);
  assert.equal(result.cleanupVerified, true);
  assert.equal(result.abortError, null);
  assert.equal(result.removeError, null);
  assert.equal(result.cleanupError, null);
  assert.equal(result.creationRequested, false);
  assert.equal(result.creationConfirmed, false);
  assert.equal(result.writableOpened, false);
  assert.equal(result.abortCompleted, false);
  assert.equal(result.removalConfirmed, false);
  assert.equal(result.targetName, "three-restored.bin");
  assert.equal(result.outputName, "three-restored.bin");
  assert.equal(result.nameSource, "browser-managed");
  assert.equal(result.bytesWritten, 3);
  assert.equal(result.outputSha256, THREE_JPG_SOURCE_SHA256);
  assert.equal(result.downgradedFromStreaming, false);
  assert.equal(result.streamingDisabledReason, "no-atomic-exclusive-create");
  assert.equal("directoryName" in result, false);
  assert.equal(downloads.length, 1);
  assert.equal(downloads[0].filename, "three-restored.bin");
  assert.equal(downloads[0].blob.size, 3);
  const downloaded = new Uint8Array(await downloads[0].blob.arrayBuffer());
  assert.equal(Buffer.from(downloaded).equals(Buffer.from(original)), true);
  assert.equal(cryptoHash(downloaded), THREE_JPG_SOURCE_SHA256);

  assertNoDangerousFsaCalls({ dir, stats }, "verifiable-handle-blob");
  assert.equal(dir.getEntryCount(), 0);
  disk.assertIntact("verifiable-handle-blob");

  const resolved = resolveEffectiveSaveMode({
    capabilities: detectSaveCapabilities(env),
    sourceHandle,
    originalLength: inspection.originalLength,
  });
  assert.equal(resolved.mode, "blob-download-bounded");
  assert.equal(resolved.sourceHandleStatus, "verifiable");
  assert.equal(resolved.reason, "bounded-blob-only");
  assert.equal(resolved.downgradedFromStreaming, false);
  assertNoDangerousFsaCalls({ dir, stats }, "verifiable-handle-blob-mode");
});

test("P1-02-SAVE-02: Blob download success reports download-initiated (callback and DOM anchor paths)", async () => {
  const { original, disguised } = loadThreeJpgFixture();

  // Callback path with hostile directory/file pickers mounted (must stay at 0 calls).
  {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const dir = createMockDirectory();
    const { env, stats } = createDirectorySaveEnv({
      dir,
      sourceDisk: disk,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });
    const downloads = [];
    const result = await pickAndSaveReveal({
      source: disk.source,
      inspection,
      suggestedName: "three.bin",
      env,
      onTriggerDownload(blob, filename) {
        downloads.push({ blob, filename });
        return undefined;
      },
    });

    assert.equal(result.ok, true);
    assert.equal(result.outcome, "download-initiated");
    assert.equal(result.mode, "blob-download-bounded");
    assert.equal(result.deliveryStatus, SAVE_DELIVERY_STATUS.DOWNLOAD_INITIATED);
    assert.equal(result.deliveryStatus, "download-initiated");
    assert.equal(result.targetState, SAVE_TARGET_STATE.DOWNLOAD_INITIATED);
    assert.equal(result.cleanupVerified, true);
    assert.equal(result.cleanedUp, true);
    assert.equal(result.creationRequested, false);
    assert.equal(result.creationConfirmed, false);
    assert.equal(result.writableOpened, false);
    assert.equal(result.abortCompleted, false);
    assert.equal(result.removalConfirmed, false);
    assert.equal(result.outputName, "three.bin");
    assert.equal(result.nameSource, "browser-managed");
    assert.equal(result.bytesWritten, 3);
    assert.equal(result.outputSha256, THREE_JPG_SOURCE_SHA256);
    assert.equal(result.downgradedFromStreaming, false);
    assert.equal(result.streamingDisabledReason, STREAMING_DISABLED_REASON);
    assertNoDangerousFsaCalls({ dir, stats }, "blob-callback-success");
    assert.equal(stats.showSaveFilePickerCalls, 0);
    assert.equal(stats.trapTruncatedSource, false);
    assert.equal(dir.getEntryCount(), 0);
    assert.equal(downloads.length, 1);
    assert.equal(downloads[0].filename, "three.bin");
    assert.equal(downloads[0].blob instanceof Blob, true);
    assert.equal(downloads[0].blob.size, 3);
    const bytes = new Uint8Array(await downloads[0].blob.arrayBuffer());
    assert.equal(Buffer.from(bytes).equals(Buffer.from(original)), true);
    disk.assertIntact("blob-callback-success");
  }

  // Built-in anchor download path.
  {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const dir = createMockDirectory();
    const events = [];
    const createdUrls = [];
    const revokedUrls = [];
    const scheduled = [];
    let appended = null;
    let removed = null;
    const anchor = {
      style: {},
      href: "",
      download: "",
      rel: "",
      parentNode: null,
      addEventListener(type, listener, capture) {
        events.push({ action: "add", type, capture });
      },
      removeEventListener(type, listener, capture) {
        events.push({ action: "remove", type, capture });
      },
      click() {
        events.push({ action: "click", href: anchor.href, download: anchor.download });
        return undefined;
      },
    };
    const body = {
      appendChild(node) {
        appended = node;
        node.parentNode = body;
        return node;
      },
      removeChild(node) {
        removed = node;
        node.parentNode = null;
        return node;
      },
    };
    const doc = {
      body,
      createElement(tag) {
        assert.equal(tag, "a");
        return anchor;
      },
      addEventListener() {},
      removeEventListener() {},
    };
    const { env, stats } = createDirectorySaveEnv({
      dir,
      sourceDisk: disk,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });
    Object.assign(env, {
      Blob,
      document: doc,
      URL: {
        createObjectURL(blob) {
          createdUrls.push(blob);
          return "blob:mock/three";
        },
        revokeObjectURL(url) {
          revokedUrls.push(url);
        },
      },
      setTimeout(fn) {
        scheduled.push(fn);
        return scheduled.length;
      },
    });

    const result = await pickAndSaveReveal({
      source: disk.source,
      inspection,
      suggestedName: "three.bin",
      env,
    });

    assert.equal(result.outcome, "download-initiated");
    assert.equal(result.mode, "blob-download-bounded");
    assert.equal(result.deliveryStatus, SAVE_DELIVERY_STATUS.DOWNLOAD_INITIATED);
    assert.equal(result.targetState, SAVE_TARGET_STATE.DOWNLOAD_INITIATED);
    assert.equal(result.cleanupVerified, true);
    assert.equal(result.creationRequested, false);
    assert.equal(result.writableOpened, false);
    assertNoDangerousFsaCalls({ dir, stats }, "blob-anchor-success");
    assert.equal(stats.showSaveFilePickerCalls, 0);
    assert.equal(dir.getEntryCount(), 0);
    assert.equal(createdUrls.length, 1);
    assert.equal(createdUrls[0].size, 3);
    const blobBytes = new Uint8Array(await createdUrls[0].arrayBuffer());
    assert.equal(Buffer.from(blobBytes).equals(Buffer.from(original)), true);
    assert.equal(events.some((event) => event.action === "click"), true);
    assert.equal(anchor.download, "three.bin");
    assert.equal(anchor.href, "blob:mock/three");
    assert.equal(anchor.rel, "noopener noreferrer");
    assert.equal(appended, anchor);
    assert.equal(removed, anchor);
    assert.equal(anchor.parentNode, null);
    assert.equal(revokedUrls.length, 0, "successful click defers URL revocation");
    assert.equal(scheduled.length, 1);
    scheduled[0]();
    assert.deepEqual(revokedUrls, ["blob:mock/three"]);
    disk.assertIntact("blob-anchor-success");
  }
});

test("P1-02-SAVE-02: blocked downloads reject with DOWNLOAD_BLOCKED", async () => {
  const { disguised } = loadThreeJpgFixture();

  // Trigger callback throws.
  {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const dir = createMockDirectory();
    const { env, stats } = createDirectorySaveEnv({
      dir,
      sourceDisk: disk,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });
    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: disk.source,
          inspection,
          suggestedName: "three.bin",
          env,
          onTriggerDownload() {
            throw new Error("popup blocker denied download");
          },
        }),
      (err) =>
        err instanceof LegacyV1Error &&
        err.code === SAVE_ERROR_CODE.DOWNLOAD_BLOCKED &&
        err.messageKey === "errorCodes.DOWNLOAD_BLOCKED" &&
        err.details &&
        err.details.causeMessage.includes("popup blocker denied download") &&
        err.outcome === "error" &&
        err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
        err.cleanupVerified === true &&
        err.cleanedUp === true &&
        err.cleanupError === null &&
        err.noTargetCreated === true &&
        err.creationRequested === false &&
        err.writableOpened === false,
    );
    assertNoDangerousFsaCalls({ dir, stats }, "download-callback-throw");
    assert.equal(stats.showSaveFilePickerCalls, 0);
    assert.equal(dir.getEntryCount(), 0);
    disk.assertIntact("download-callback-throw");
  }

  // Trigger callback returns false or { initiated: false }.
  for (const { label, outcome } of [
    { label: "callback-returns-false", outcome: false },
    { label: "callback-returns-initiated-false", outcome: { initiated: false } },
  ]) {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const dir = createMockDirectory();
    const { env, stats } = createDirectorySaveEnv({
      dir,
      sourceDisk: disk,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });
    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: disk.source,
          inspection,
          suggestedName: "three.bin",
          env,
          onTriggerDownload() {
            return outcome;
          },
        }),
      (err) =>
        err instanceof LegacyV1Error &&
        err.code === SAVE_ERROR_CODE.DOWNLOAD_BLOCKED &&
        err.messageKey === "errorCodes.DOWNLOAD_BLOCKED" &&
        err.outcome === "error" &&
        err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
        err.cleanedUp === true &&
        err.cleanupVerified === true &&
        err.cleanupError === null &&
        err.noTargetCreated === true &&
        err.creationRequested === false &&
        err.writableOpened === false,
    );
    assertNoDangerousFsaCalls({ dir, stats }, label);
    assert.equal(stats.showSaveFilePickerCalls, 0, label);
    assert.equal(dir.getEntryCount(), 0, label);
    disk.assertIntact(label);
  }

  // Click event intercepted via preventDefault().
  {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const dir = createMockDirectory();
    const clickListeners = [];
    const revokedUrls = [];
    const scheduled = [];
    let removeCalls = 0;
    const anchor = {
      style: {},
      parentNode: null,
      addEventListener(type, listener) {
        if (type === "click") clickListeners.push(listener);
      },
      removeEventListener(type, listener) {
        if (type === "click") {
          const index = clickListeners.indexOf(listener);
          if (index >= 0) clickListeners.splice(index, 1);
        }
      },
      click() {
        const event = { target: anchor, defaultPrevented: true };
        for (const listener of clickListeners.slice()) {
          listener(event);
        }
        return undefined;
      },
    };
    const body = {
      appendChild(node) {
        node.parentNode = body;
        return node;
      },
      removeChild(node) {
        removeCalls += 1;
        node.parentNode = null;
        return node;
      },
    };
    const doc = {
      body,
      createElement() {
        return anchor;
      },
      addEventListener(type, listener) {
        if (type === "click") clickListeners.push(listener);
      },
      removeEventListener(type, listener) {
        if (type === "click") {
          const index = clickListeners.indexOf(listener);
          if (index >= 0) clickListeners.splice(index, 1);
        }
      },
    };
    const { env, stats } = createDirectorySaveEnv({
      dir,
      sourceDisk: disk,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });
    Object.assign(env, {
      document: doc,
      URL: {
        createObjectURL() {
          return "blob:mock/blocked";
        },
        revokeObjectURL(url) {
          revokedUrls.push(url);
        },
      },
      setTimeout(fn) {
        scheduled.push(fn);
        return scheduled.length;
      },
    });

    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: disk.source,
          inspection,
          suggestedName: "three.bin",
          env,
        }),
      (err) =>
        err instanceof LegacyV1Error &&
        err.code === SAVE_ERROR_CODE.DOWNLOAD_BLOCKED &&
        err.messageKey === "errorCodes.DOWNLOAD_BLOCKED" &&
        /defaultPrevented|intercepted/i.test(err.message) &&
        err.outcome === "error" &&
        err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
        err.cleanedUp === true &&
        err.cleanupVerified === true &&
        err.cleanupError === null &&
        err.noTargetCreated === true &&
        err.creationRequested === false &&
        err.writableOpened === false,
    );
    assert.equal(clickListeners.length, 0, "all click listeners must be detached");
    assert.equal(removeCalls, 1);
    assert.equal(anchor.parentNode, null);
    assert.deepEqual(revokedUrls, ["blob:mock/blocked"]);
    assert.equal(scheduled.length, 0);
    assertNoDangerousFsaCalls({ dir, stats }, "download-click-defaultPrevented");
    assert.equal(stats.showSaveFilePickerCalls, 0);
    assert.equal(dir.getEntryCount(), 0);
    disk.assertIntact("download-click-defaultPrevented");
  }
});

test("P1-02-SAVE-02 (R5): bounded Blob write/read failures attach truthful not_created metadata without filesystem mutation", async () => {
  const { disguised } = loadThreeJpgFixture();

  // Custom reveal sink failure -> WRITE_ERROR with no target creation.
  {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const sourceHandle = createSourceHandleProbe({ isSameEntry: () => false });
    const dir = createMockDirectory();
    const { env, stats } = createDirectorySaveEnv({ dir, sourceDisk: disk });
    let downloadCalls = 0;

    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: disk.source,
          sourceHandle,
          inspection,
          suggestedName: "write-fail-output.bin",
          env,
          async revealOneLayer(_source, _inspection, sink) {
            await sink.write(new Uint8Array([0x01, 0x02]));
            throw new Error("mock write failure");
          },
          onTriggerDownload() {
            downloadCalls += 1;
          },
        }),
      (err) =>
        err instanceof LegacyV1Error &&
        err.code === SAVE_ERROR_CODE.WRITE_ERROR &&
        err.messageKey === "errorCodes.WRITE_ERROR" &&
        /mock write failure/.test(err.message) &&
        err.outcome === "error" &&
        err.cancelKind === undefined &&
        err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
        err.cleanupVerified === true &&
        err.cleanedUp === true &&
        err.cleanupError === null &&
        err.abortError === null &&
        err.removeError === null &&
        err.noTargetCreated === true &&
        err.creationRequested === false &&
        err.creationConfirmed === false &&
        err.writableOpened === false &&
        err.abortCompleted === false &&
        err.removalConfirmed === false &&
        err.details &&
        err.details.unexpectedAbort === false &&
        /mock write failure/.test(err.details.causeMessage || ""),
    );
    assert.equal(downloadCalls, 0);
    assertNoDangerousFsaCalls({ dir, stats }, "write-fail-metadata");
    assert.equal(stats.showSaveFilePickerCalls, 0);
    assert.equal(dir.getEntryCount(), 0);
    disk.assertIntact("write-fail-metadata");
  }

  // Real lower-layer read failure -> READ_ERROR preserved, not_created metadata intact.
  {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const dir = createMockDirectory();
    const { env, stats } = createDirectorySaveEnv({ dir, sourceDisk: disk });
    const failingSource = {
      size: disk.bytes.byteLength,
      name: "three.bin.jpg",
      async readRange() {
        throw new Error("mock read failure");
      },
    };
    let downloadCalls = 0;

    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: failingSource,
          inspection,
          suggestedName: "read-fail-output.bin",
          env,
          onTriggerDownload() {
            downloadCalls += 1;
          },
        }),
      (err) =>
        err instanceof LegacyV1Error &&
        err.code === "READ_ERROR" &&
        err.messageKey === "errorCodes.READ_ERROR" &&
        /mock read failure/.test(err.message) &&
        err.outcome === "error" &&
        err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
        err.cleanupVerified === true &&
        err.cleanedUp === true &&
        err.cleanupError === null &&
        err.noTargetCreated === true &&
        err.creationRequested === false &&
        err.creationConfirmed === false &&
        err.writableOpened === false &&
        err.abortCompleted === false &&
        err.removalConfirmed === false,
    );
    assert.equal(downloadCalls, 0);
    assertNoDangerousFsaCalls({ dir, stats }, "read-fail-metadata");
    assert.equal(dir.getEntryCount(), 0);
    disk.assertIntact("read-fail-metadata");
  }
});

test("P1-02-SAVE-02 (R5): pre-aborted and mid-reveal cancellation keep AbortError with clean not_created metadata and no cleanup detail", async () => {
  const { disguised } = loadThreeJpgFixture();

  // Pre-aborted signal: reveal never runs.
  {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const dir = createMockDirectory();
    const { env, stats } = createDirectorySaveEnv({ dir, sourceDisk: disk });
    const controller = new AbortController();
    controller.abort();
    let revealCalls = 0;
    let downloadCalls = 0;

    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: disk.source,
          sourceHandle: createSourceHandleProbe({ isSameEntry: () => false }),
          inspection,
          suggestedName: "pre-aborted.bin",
          signal: controller.signal,
          env,
          async revealOneLayer() {
            revealCalls += 1;
            return { bytesWritten: 3, outputSha256: THREE_JPG_SOURCE_SHA256 };
          },
          onTriggerDownload() {
            downloadCalls += 1;
          },
        }),
      (err) =>
        isAbortError(err) &&
        err.name === "AbortError" &&
        err.code === "ABORTED" &&
        err.outcome === "cancelled" &&
        err.cancelKind === "user-cancel" &&
        err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
        err.cleanupVerified === true &&
        err.cleanedUp === true &&
        err.cleanupError === null &&
        err.abortError === null &&
        err.removeError === null &&
        err.noTargetCreated === true &&
        err.creationRequested === false &&
        err.creationConfirmed === false &&
        err.writableOpened === false &&
        err.abortCompleted === false &&
        err.removalConfirmed === false &&
        err.targetName === "pre-aborted.bin" &&
        /Save cancelled by user before starting/.test(err.message),
    );
    assert.equal(revealCalls, 0);
    assert.equal(downloadCalls, 0);
    assertNoDangerousFsaCalls({ dir, stats }, "pre-aborted-cancel");
    assert.equal(dir.getEntryCount(), 0);
    disk.assertIntact("pre-aborted-cancel");
  }

  // Mid-reveal abort observed after reveal returns (no Blob download initiated).
  {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const dir = createMockDirectory();
    const { env, stats } = createDirectorySaveEnv({ dir, sourceDisk: disk });
    const controller = new AbortController();
    let downloadCalls = 0;

    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: disk.source,
          inspection,
          suggestedName: "mid-reveal-cancel.bin",
          signal: controller.signal,
          env,
          async revealOneLayer(_source, _inspection, sink) {
            await sink.write(new Uint8Array([0x11, 0x22]));
            controller.abort();
            await sink.write(new Uint8Array([0x33]));
            return { bytesWritten: 3, outputSha256: THREE_JPG_SOURCE_SHA256 };
          },
          onTriggerDownload() {
            downloadCalls += 1;
          },
        }),
      (err) =>
        isAbortError(err) &&
        err.name === "AbortError" &&
        err.code === "ABORTED" &&
        err.outcome === "cancelled" &&
        err.cancelKind === "user-cancel" &&
        err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
        err.cleanupVerified === true &&
        err.cleanedUp === true &&
        err.cleanupError === null &&
        err.abortError === null &&
        err.removeError === null &&
        err.noTargetCreated === true &&
        err.creationRequested === false &&
        err.creationConfirmed === false &&
        err.writableOpened === false &&
        err.abortCompleted === false &&
        err.removalConfirmed === false &&
        err.targetName === "mid-reveal-cancel.bin" &&
        /Reveal cancelled; in-memory chunks discarded/.test(err.message),
    );
    assert.equal(downloadCalls, 0);
    assertNoDangerousFsaCalls({ dir, stats }, "mid-reveal-cancel");
    assert.equal(dir.getEntryCount(), 0);
    disk.assertIntact("mid-reveal-cancel");
  }
});

test("P1-02-SAVE-01 (R5): all 5 dangerous filesystem APIs are unreachable; showSaveFilePicker/showDirectoryPicker traps never run; 02-three-jpg stays 11 B", async () => {
  const { disguised } = loadThreeJpgFixture();
  const disk = createMockDiskFile(disguised, "three.bin.jpg", {
    expectedLength: 11,
    expectedSha256: THREE_JPG_GOLDEN_SHA256,
  });
  const inspection = await inspectThreeJpg(disk);
  const existingBytes = deterministicBytes(12, 0x9191);
  const existingSha = cryptoHash(existingBytes);
  const dir = createMockDirectory({
    initialEntries: { "three.bin.jpg": disguised },
  });
  const { env, stats } = createDirectorySaveEnv({
    dir,
    sourceDisk: disk,
    includeDirectoryPicker: true,
    includeSaveFileTrap: true,
    isSecureContext: true,
  });

  assert.equal(typeof env.showSaveFilePicker, "function");
  assert.equal(typeof env.showDirectoryPicker, "function");

  const saveSource = fs.readFileSync(path.join(SOURCE_DIR, "io/save.js"), "utf8");
  assertSourceTextHasZeroDangerousApis(saveSource, "src/io/save.js");
  const runnerSource = fs.readFileSync(path.join(SOURCE_DIR, "ui/runner.js"), "utf8");
  assertSourceTextHasZeroDangerousApis(runnerSource, "src/ui/runner.js");
  for (const fn of [
    detectSaveCapabilities,
    resolveEffectiveSaveMode,
    pickAndSaveReveal,
    hasVerifiableSourceHandle,
    validateTargetFileName,
  ]) {
    const fnText = fn.toString();
    for (const api of DANGEROUS_FSA_APIS) {
      assert.equal(
        new RegExp(`\\b${api}\\b`).test(fnText),
        false,
        `${fn.name} must not reference ${api}`,
      );
    }
  }

  const caps = detectSaveCapabilities(env);
  assert.equal(caps.mode, "blob-download-bounded");
  assert.equal(caps.supportsDirectoryStream, false);
  assert.equal(caps.supportsStreamingSave, false);
  assert.equal(caps.streamingDisabledReason, "no-atomic-exclusive-create");
  assert.equal(caps.maxBlobFallbackBytes, MAX_BLOB_FALLBACK_BYTES);
  assertNoDangerousFsaCalls({ dir, stats }, "capabilities-r5");
  disk.assertIntact("capabilities-r5");

  const sourceHandle = createSourceHandleProbe({ isSameEntry: () => false });
  const resolved = resolveEffectiveSaveMode({
    capabilities: caps,
    sourceHandle,
    originalLength: inspection.originalLength,
  });
  assert.equal(resolved.mode, "blob-download-bounded");
  assert.equal(resolved.sourceHandleStatus, "verifiable");
  assert.equal(resolved.reason, "bounded-blob-only");
  assertNoDangerousFsaCalls({ dir, stats }, "resolve-mode-r5");
  assert.equal(stats.trapTruncatedSource, false);
  disk.assertIntact("resolve-mode-r5");

  const downloads = [];
  const result = await pickAndSaveReveal({
    source: disk.source,
    sourceHandle,
    inspection,
    suggestedName: "three-restored.bin",
    env,
    onTriggerDownload(blob, filename) {
      downloads.push({ blob, filename });
    },
  });

  assert.equal(result.ok, true);
  assert.equal(result.outcome, "download-initiated");
  assert.equal(result.mode, "blob-download-bounded");
  assert.equal(result.deliveryStatus, SAVE_DELIVERY_STATUS.DOWNLOAD_INITIATED);
  assert.equal(result.targetState, SAVE_TARGET_STATE.DOWNLOAD_INITIATED);
  assert.equal(result.bytesWritten, 3);
  assert.equal(result.outputSha256, THREE_JPG_SOURCE_SHA256);
  assert.equal(downloads.length, 1);
  const downloaded = new Uint8Array(await downloads[0].blob.arrayBuffer());
  assert.equal(Buffer.from(downloaded).equals(Buffer.from(loadThreeJpgFixture().original)), true);
  assertNoDangerousFsaCalls({ dir, stats }, "trap-never-used");
  assert.equal(stats.showSaveFilePickerCalls, 0, "showSaveFilePicker call count must be 0");
  assert.equal(stats.showDirectoryPickerCalls, 0, "showDirectoryPicker call count must be 0");
  assert.equal(stats.trapTruncatedSource, false);
  assert.equal(dir.getEntryCount(), 1);
  assertDirEntryBytes(
    dir,
    "three.bin.jpg",
    disguised,
    THREE_JPG_GOLDEN_SHA256,
    "trap-never-used-existing",
  );
  assert.equal(disk.bytes.byteLength, 11, "source must remain 11 B (never truncated to 0 B)");
  assert.equal(cryptoHash(disk.bytes), THREE_JPG_GOLDEN_SHA256);
  disk.assertIntact("trap-never-used");

  // Trap mounted on window/globalThis is also never called by the real UI save flow, and
  // pre-existing directory output stays byte-for-byte intact.
  {
    const uiDisk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const uiDir = createMockDirectory({
      initialEntries: { "three-restored.bin": existingBytes },
    });
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({
      dir: uiDir,
      sourceDisk: uiDisk,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });
    const ui = await mountRestorerUi({
      lang: "zh-CN",
      showDirectoryPicker: uiEnv.showDirectoryPicker,
      showSaveFilePicker: uiEnv.showSaveFilePicker,
      isSecureContext: true,
    });
    try {
      assert.equal(
        typeof ui.window.showSaveFilePicker,
        "function",
        "pre-truncation trap must be mounted on window",
      );
      assert.equal(
        typeof ui.window.showDirectoryPicker,
        "function",
        "directory picker trap must be mounted on window",
      );
      assert.equal(typeof globalThis.showSaveFilePicker, "function");
      assert.equal(typeof globalThis.showDirectoryPicker, "function");
      const file = new File([disguised], "three.bin.jpg", {
        type: "application/octet-stream",
      });
      await ui.selectViaInput(file);
      ui.setOutputName("three-restored.bin");
      assert.equal(await ui.save(), "success");
      const zh = ui.readPanels();
      assert.equal(zh.lang, "zh-CN");
      assert.equal(zh.phase, "success");
      assert.equal(zh.success.title, "已发起单层下载");
      assert.match(zh.success.subtitle, /实际保存结果请在浏览器下载记录中核对/);
      assert.match(zh.success.subtitle, /源文件未被修改/);
      assert.equal(zh.success.directoryHidden, true);
      assert.match(zh.success.outputName, /three-restored\.bin（最终保存名以浏览器下载管理器为准）/);
      assert.match(zh.success.saveMode, /有界浏览器下载（上限 256 MiB）/);
      assert.equal(zh.success.outputBytes, "3 字节");
      assert.equal(zh.success.shaValue, THREE_JPG_SOURCE_SHA256);
      assert.match(zh.success.shaCaveat, /仅对应本次生成并尝试发起下载的输出字节/);
      const en = ui.toggleLanguage();
      assert.equal(en.lang, "en");
      assert.equal(en.phase, "success");
      assert.equal(en.success.title, "Single-layer download initiated");
      assert.match(en.success.subtitle, /verify the saved file in your browser downloads/i);
      assert.match(en.success.subtitle, /source file was not modified/i);
      assert.equal(en.success.directoryHidden, true);
      assert.match(en.success.outputName, /three-restored\.bin \(final name controlled by browser\)/);
      assert.match(en.success.saveMode, /Bounded Browser Download \(max 256 MiB\)/);
      assert.equal(en.success.outputBytes, "3 bytes");
      assert.equal(en.success.shaValue, THREE_JPG_SOURCE_SHA256);
      assert.match(en.success.shaCaveat, /covers only the output bytes generated for this download attempt/i);
      assert.equal(ui.capturedLongTimeouts.includes(60000), true);
      assert.equal(uiStats.showSaveFilePickerCalls, 0);
      assert.equal(uiStats.showDirectoryPickerCalls, 0);
      assert.equal(uiStats.trapTruncatedSource, false);
      assertNoDangerousFsaCalls({ dir: uiDir, stats: uiStats }, "window-trap-never-used");
      assert.equal(uiDir.getEntryCount(), 1);
      assertDirEntryBytes(
        uiDir,
        "three-restored.bin",
        existingBytes,
        existingSha,
        "window-trap-never-used-existing",
      );
      uiDisk.assertIntact("window-trap-never-used");
      await assertBlobFileIntact(file, 11, THREE_JPG_GOLDEN_SHA256, "window-trap-file");
    } finally {
      ui.restore();
    }
  }
});

test("P1-02-SAVE-01 (R5): pre-existing same-name files and directories are never probed or mutated; invalid target names rejected before reveal/download", async () => {
  const { original, disguised } = loadThreeJpgFixture();
  const existingOther = deterministicBytes(12, 0x6161);
  const existingOtherSha = cryptoHash(existingOther);

  // Existing same-name source file, existing output file, and existing directory entry.
  for (const scenario of [
    {
      label: "existing-source-name",
      initialEntries: { "three.bin.jpg": disguised },
      suggestedName: "three.bin.jpg",
      verify(dir) {
        assertDirEntryBytes(
          dir,
          "three.bin.jpg",
          disguised,
          THREE_JPG_GOLDEN_SHA256,
          "existing-source-name",
        );
      },
    },
    {
      label: "existing-other-file",
      initialEntries: { "three-restored.bin": existingOther },
      suggestedName: "three-restored.bin",
      verify(dir) {
        assertDirEntryBytes(
          dir,
          "three-restored.bin",
          existingOther,
          existingOtherSha,
          "existing-other-file",
        );
      },
    },
    {
      label: "existing-directory",
      initialEntries: { "three-restored.bin": { kind: "dir" } },
      suggestedName: "three-restored.bin",
      verify(dir) {
        assert.equal(dir.getEntry("three-restored.bin").kind, "dir");
      },
    },
  ]) {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const dir = createMockDirectory({ initialEntries: scenario.initialEntries });
    const { env, stats } = createDirectorySaveEnv({
      dir,
      sourceDisk: disk,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });
    const downloads = [];
    const result = await pickAndSaveReveal({
      source: disk.source,
      inspection,
      suggestedName: scenario.suggestedName,
      env,
      onTriggerDownload(blob, filename) {
        downloads.push({ blob, filename });
      },
    });
    assert.equal(result.ok, true, scenario.label);
    assert.equal(result.mode, "blob-download-bounded", scenario.label);
    assert.equal(result.deliveryStatus, SAVE_DELIVERY_STATUS.DOWNLOAD_INITIATED, scenario.label);
    assert.equal(result.targetState, SAVE_TARGET_STATE.DOWNLOAD_INITIATED, scenario.label);
    assert.equal(result.bytesWritten, 3, scenario.label);
    assert.equal(result.outputSha256, THREE_JPG_SOURCE_SHA256, scenario.label);
    assert.equal(downloads.length, 1, scenario.label);
    const downloaded = new Uint8Array(await downloads[0].blob.arrayBuffer());
    assert.equal(Buffer.from(downloaded).equals(Buffer.from(original)), true, scenario.label);
    assertNoDangerousFsaCalls({ dir, stats }, scenario.label);
    assert.equal(stats.showSaveFilePickerCalls, 0, scenario.label);
    assert.equal(dir.getEntryCount(), 1, scenario.label);
    scenario.verify(dir);
    disk.assertIntact(scenario.label);
  }

  // Hostile directory hooks (probe/write/remove/same-entry all throw) are never invoked.
  {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const dir = createMockDirectory({
      onProbe() {
        throw makeDomError("NotAllowedError", "permission denied while probing");
      },
      removeEntryMode: "throw",
      createWritableMode: "throw",
      targetIsSameEntry: "throw",
    });
    const { env, stats } = createDirectorySaveEnv({
      dir,
      sourceDisk: disk,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });
    const downloads = [];
    const result = await pickAndSaveReveal({
      source: disk.source,
      inspection,
      suggestedName: "three-restored.bin",
      env,
      onTriggerDownload(blob, filename) {
        downloads.push({ blob, filename });
      },
    });
    assert.equal(result.ok, true);
    assert.equal(result.bytesWritten, 3);
    assert.equal(result.outputSha256, THREE_JPG_SOURCE_SHA256);
    assert.equal(downloads.length, 1);
    assertNoDangerousFsaCalls({ dir, stats }, "hostile-directory-hooks");
    assert.equal(dir.getEntryCount(), 0);
    disk.assertIntact("hostile-directory-hooks");
  }

  // Invalid target names are rejected before any picker/probe/reveal/download.
  for (const badName of ["", ".", "..", "nested/evil.bin", "nested\\evil.bin", "bad\u0001name"]) {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const dir = createMockDirectory({
      initialEntries: { "three-restored.bin": existingOther },
    });
    const { env, stats } = createDirectorySaveEnv({
      dir,
      sourceDisk: disk,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });
    let revealCalls = 0;
    let downloadCalls = 0;
    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: disk.source,
          inspection,
          suggestedName: badName,
          env,
          async revealOneLayer() {
            revealCalls += 1;
            return { bytesWritten: 3, outputSha256: THREE_JPG_SOURCE_SHA256 };
          },
          onTriggerDownload() {
            downloadCalls += 1;
          },
        }),
      (err) =>
        err instanceof LegacyV1Error &&
        err.code === SAVE_ERROR_CODE.INVALID_TARGET_NAME &&
        err.messageKey === "errorCodes.INVALID_TARGET_NAME" &&
        err.outcome === "error" &&
        err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
        err.cleanupVerified === true &&
        err.cleanedUp === true &&
        err.noTargetCreated === true &&
        err.creationRequested === false &&
        err.writableOpened === false,
    );
    const label = `invalid-name-${JSON.stringify(badName)}`;
    assert.equal(revealCalls, 0, label);
    assert.equal(downloadCalls, 0, label);
    assertNoDangerousFsaCalls({ dir, stats }, label);
    assertDirEntryBytes(dir, "three-restored.bin", existingOther, existingOtherSha, label);
    disk.assertIntact(label);
  }
});

test("P1-02-SAVE-01 (R5): source handles without verifiable isSameEntry still use bounded Blob without calling filesystem APIs", async () => {
  const { original, disguised } = loadThreeJpgFixture();
  const existingOther = deterministicBytes(12, 0x5252);
  const existingOtherSha = cryptoHash(existingOther);

  // Non-empty sourceHandle lacking isSameEntry.
  {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const sourceHandle = { name: "three.bin.jpg" };
    assert.equal(hasVerifiableSourceHandle(sourceHandle), false);
    const dir = createMockDirectory();
    const { env, stats } = createDirectorySaveEnv({ dir, sourceDisk: disk });
    const downloads = [];
    const result = await pickAndSaveReveal({
      source: disk.source,
      sourceHandle,
      inspection,
      suggestedName: "three-restored.bin",
      env,
      onTriggerDownload(blob, filename) {
        downloads.push({ blob, filename });
      },
    });
    assert.equal(result.ok, true);
    assert.equal(result.mode, "blob-download-bounded");
    assert.equal(result.bytesWritten, 3);
    assert.equal(result.outputSha256, THREE_JPG_SOURCE_SHA256);
    assert.equal(downloads.length, 1);
    const downloaded = new Uint8Array(await downloads[0].blob.arrayBuffer());
    assert.equal(Buffer.from(downloaded).equals(Buffer.from(original)), true);
    assertNoDangerousFsaCalls({ dir, stats }, "source-handle-missing-isSameEntry");
    assert.equal(dir.getEntryCount(), 0);
    disk.assertIntact("source-handle-missing-isSameEntry");
    const resolved = resolveEffectiveSaveMode({
      capabilities: detectSaveCapabilities(env),
      sourceHandle,
      originalLength: 3,
    });
    assert.equal(resolved.mode, "blob-download-bounded");
    assert.equal(resolved.sourceHandleStatus, "missing-is-same-entry");
    assert.equal(resolved.reason, "bounded-blob-only");
  }

  // Throwing isSameEntry on both source and target handles must never be invoked.
  {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    let sourceIsSameEntryCalls = 0;
    const sourceHandle = {
      name: "three.bin.jpg",
      isSameEntry() {
        sourceIsSameEntryCalls += 1;
        throw new Error("source isSameEntry must never be called");
      },
    };
    const dir = createMockDirectory({
      initialEntries: { "three-restored.bin": existingOther },
      targetIsSameEntry() {
        throw new Error("target isSameEntry must never be called");
      },
    });
    const { env, stats } = createDirectorySaveEnv({ dir, sourceDisk: disk });
    const downloads = [];
    const result = await pickAndSaveReveal({
      source: disk.source,
      sourceHandle,
      inspection,
      suggestedName: "three-restored.bin",
      env,
      onTriggerDownload(blob, filename) {
        downloads.push({ blob, filename });
      },
    });
    assert.equal(result.ok, true);
    assert.equal(result.mode, "blob-download-bounded");
    assert.equal(result.bytesWritten, 3);
    assert.equal(result.outputSha256, THREE_JPG_SOURCE_SHA256);
    assert.equal(downloads.length, 1);
    assert.equal(sourceIsSameEntryCalls, 0);
    assertNoDangerousFsaCalls({ dir, stats }, "source-handle-throwing-isSameEntry");
    assertDirEntryBytes(dir, "three-restored.bin", existingOther, existingOtherSha, "source-handle-throwing");
    disk.assertIntact("source-handle-throwing-isSameEntry");
  }

  // Same-source handle (isSameEntry === true if ever called) plus targetIsSameEntry === true.
  {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    let sourceIsSameEntryCalls = 0;
    const sourceHandle = createSourceHandleProbe({
      name: "three.bin.jpg",
      isSameEntry() {
        sourceIsSameEntryCalls += 1;
        return true;
      },
    });
    const dir = createMockDirectory({
      initialEntries: { "three-restored.bin": existingOther },
      targetIsSameEntry: true,
      removeEntryMode: "ok",
    });
    const { env, stats } = createDirectorySaveEnv({ dir, sourceDisk: disk });
    const downloads = [];
    const result = await pickAndSaveReveal({
      source: disk.source,
      sourceHandle,
      inspection,
      suggestedName: "three-restored.bin",
      env,
      onTriggerDownload(blob, filename) {
        downloads.push({ blob, filename });
      },
    });
    assert.equal(result.ok, true);
    assert.equal(result.mode, "blob-download-bounded");
    assert.equal(result.bytesWritten, 3);
    assert.equal(result.outputSha256, THREE_JPG_SOURCE_SHA256);
    assert.equal(downloads.length, 1);
    assert.equal(sourceIsSameEntryCalls, 0);
    assertNoDangerousFsaCalls({ dir, stats }, "same-source-never-called");
    assertDirEntryBytes(dir, "three-restored.bin", existingOther, existingOtherSha, "same-source-never-called");
    disk.assertIntact("same-source-never-called");
  }
});

function createReadErrorFile({ bytes, name, failFromSliceCall, error }) {
  let sliceCalls = 0;
  return {
    name,
    size: bytes.byteLength,
    slice(start, end) {
      sliceCalls += 1;
      const call = sliceCalls;
      const chunk = bytes.slice(start, end);
      return {
        async arrayBuffer() {
          if (call >= failFromSliceCall) {
            throw error;
          }
          return chunk.buffer.slice(chunk.byteOffset, chunk.byteOffset + chunk.byteLength);
        },
      };
    },
  };
}

test("P1-02-SAVE-02 (R5): pre-start or user cancellation reports truthful not_created cancelled UI in zh-CN and en without picker claims", async () => {
  const { disguised } = loadThreeJpgFixture();

  // API: pre-aborted signal cancels before any picker/reveal/download.
  {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const dir = createMockDirectory();
    const { env, stats } = createDirectorySaveEnv({ dir, sourceDisk: disk });
    const controller = new AbortController();
    controller.abort();
    let revealCalls = 0;
    let downloadCalls = 0;

    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: disk.source,
          inspection,
          suggestedName: "three-restored.bin",
          signal: controller.signal,
          env,
          async revealOneLayer() {
            revealCalls += 1;
            return { bytesWritten: 3, outputSha256: THREE_JPG_SOURCE_SHA256 };
          },
          onTriggerDownload() {
            downloadCalls += 1;
          },
        }),
      (err) =>
        isAbortError(err) &&
        err.name === "AbortError" &&
        err.code === "ABORTED" &&
        err.outcome === "cancelled" &&
        err.cancelKind === "user-cancel" &&
        err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
        err.cleanupVerified === true &&
        err.cleanedUp === true &&
        err.cleanupError === null &&
        err.noTargetCreated === true &&
        err.creationRequested === false &&
        err.creationConfirmed === false &&
        err.writableOpened === false &&
        err.abortCompleted === false &&
        err.removalConfirmed === false &&
        err.targetName === "three-restored.bin",
    );
    assert.equal(revealCalls, 0);
    assert.equal(downloadCalls, 0);
    assertNoDangerousFsaCalls({ dir, stats }, "picker-cancel-api-r5");
    assert.equal(dir.getEntryCount(), 0);
    disk.assertIntact("picker-cancel-api-r5");
  }

  // UI: user clicks Cancel right after Save starts -> Blob cancelled panel, never picker text.
  {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const dir = createMockDirectory();
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir, sourceDisk: disk });
    const ui = await mountRestorerUi({
      lang: "zh-CN",
      showDirectoryPicker: uiEnv.showDirectoryPicker,
      showSaveFilePicker: uiEnv.showSaveFilePicker,
      isSecureContext: true,
    });
    try {
      const file = new File([disguised], "three.bin.jpg", {
        type: "application/octet-stream",
      });
      await ui.selectViaInput(file);
      ui.setOutputName("three-restored.bin");
      const savePromise = ui.save();
      ui.clickCancel();
      const outcome = await savePromise;
      assert.equal(outcome, "cancelled");

      const zh = ui.readPanels();
      assert.equal(zh.lang, "zh-CN");
      assert.equal(zh.phase, "cancelled");
      assert.equal(ui.get("error-panel").hidden, true);
      assert.equal(zh.cancelled.cleanupWarningHidden, true);
      assert.match(zh.cancelled.body, /操作已由用户中止，已丢弃内存中的临时分块，未发起下载/);
      assert.match(zh.cancelled.body, /源文件未受影响/);
      assert.equal(zh.cancelled.cleanupWarningBody, "");
      assert.equal(
        /你在选择保存位置时取消|未创建新目标文件|before any target file was created/i.test(
          zh.visibleText,
        ),
        false,
        "zh-CN cancelled panel must not claim picker cancellation or not_created",
      );

      const en = ui.toggleLanguage();
      assert.equal(en.lang, "en");
      assert.equal(en.phase, "cancelled");
      assert.equal(en.cancelled.cleanupWarningHidden, true);
      assert.match(
        en.cancelled.body,
        /Operation cancelled by user and temporary in-memory chunks were discarded before downloading; source file untouched/i,
      );
      assert.equal(en.cancelled.cleanupWarningBody, "");
      assert.equal(
        /Cancelled in the save picker|before any target file was created|not_created/i.test(
          en.visibleText,
        ),
        false,
        "en cancelled panel must not claim picker cancellation or not_created",
      );

      assertNoDangerousFsaCalls({ dir, stats: uiStats }, "picker-cancel-ui-r5");
      assert.equal(dir.getEntryCount(), 0);
      disk.assertIntact("picker-cancel-ui-r5");
      await assertBlobFileIntact(file, 11, THREE_JPG_GOLDEN_SHA256, "picker-cancel-ui-r5-file");
    } finally {
      ui.restore();
    }
  }
});

test("P1-02-SAVE-02 (R5): bounded Blob read/download failures render truthful not_created cleanup notes in zh-CN and en", async () => {
  const { disguised } = loadThreeJpgFixture();
  const goldenBytes = Uint8Array.from(disguised);

  // UI real READ_ERROR path: inspection reads succeed, reveal read throws a plain Error.
  {
    const dir = createMockDirectory();
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({
      dir,
      sourceDisk: { bytes: Uint8Array.from(disguised) },
    });
    const ui = await mountRestorerUi({
      lang: "zh-CN",
      showDirectoryPicker: uiEnv.showDirectoryPicker,
      showSaveFilePicker: uiEnv.showSaveFilePicker,
      isSecureContext: true,
    });
    try {
      const readError = new Error("disk read failed");
      const customFile = createReadErrorFile({
        bytes: goldenBytes,
        name: "three.bin.jpg",
        failFromSliceCall: 3,
        error: readError,
      });
      await ui.selectViaInput(customFile);
      ui.setOutputName("read-error-ui.bin");
      assert.equal(await ui.save(), "error");

      const zh = ui.readPanels();
      assert.equal(zh.lang, "zh-CN");
      assert.equal(zh.phase, "error");
      assert.equal(ui.get("cancelled-panel").hidden, true);
      assert.equal(zh.error.title, "还原过程中发生错误");
      assert.match(
        zh.error.body,
        /读取或预检所选文件失败，请确认文件权限及存储状态后重试/,
      );
      assert.equal(zh.error.cleanupWarningHidden, true);
      assert.match(zh.error.cleanupNote, /targetState: not_created/);
      assert.match(zh.error.cleanupNote, /源文件未受影响/);
      assert.equal(/possible_leftover|created_and_removed/.test(zh.visibleText), false);

      const en = ui.toggleLanguage();
      assert.equal(en.lang, "en");
      assert.equal(en.phase, "error");
      assert.equal(ui.get("cancelled-panel").hidden, true);
      assert.equal(en.error.title, "Restore failed");
      assert.match(
        en.error.body,
        /Failed to read or inspect the selected file\. Check file permissions and storage state and try again/,
      );
      assert.equal(en.error.cleanupWarningHidden, true);
      assert.match(en.error.cleanupNote, /targetState: not_created/);
      assert.match(en.error.cleanupNote, /source file untouched/i);
      assert.equal(/possible_leftover|created_and_removed/.test(en.visibleText), false);

      assertNoDangerousFsaCalls({ dir, stats: uiStats }, "truthful-read-error-ui");
      assert.equal(dir.getEntryCount(), 0);
      assert.equal(
        Buffer.from(goldenBytes).equals(Buffer.from(disguised)),
        true,
      );
    } finally {
      ui.restore();
    }
  }

  // UI DOWNLOAD_BLOCKED path with pickers mounted: truthful error panel and not_created note.
  {
    const dir = createMockDirectory();
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
    const ui = await mountRestorerUi({
      lang: "zh-CN",
      showDirectoryPicker: uiEnv.showDirectoryPicker,
      showSaveFilePicker: uiEnv.showSaveFilePicker,
      isSecureContext: true,
    });
    try {
      const file = new File([disguised], "three.bin.jpg", {
        type: "application/octet-stream",
      });
      await ui.selectViaInput(file);
      ui.setOutputName("blocked-ui.bin");
      ui.setAnchorFactory((anchor) => {
        anchor.click = () => false;
      });
      assert.equal(await ui.save(), "error");

      const zh = ui.readPanels();
      assert.equal(zh.phase, "error");
      assert.equal(ui.get("cancelled-panel").hidden, true);
      assert.match(zh.error.title, /DOWNLOAD_BLOCKED/);
      assert.match(zh.error.body, /浏览器未能发起下载/);
      assert.equal(zh.error.cleanupWarningHidden, true);
      assert.match(zh.error.cleanupNote, /targetState: not_created/);
      assert.match(zh.error.cleanupNote, /源文件未受影响/);
      assert.equal(/possible_leftover|created_and_removed/.test(zh.visibleText), false);

      const en = ui.toggleLanguage();
      assert.equal(en.phase, "error");
      assert.equal(ui.get("cancelled-panel").hidden, true);
      assert.match(en.error.title, /DOWNLOAD_BLOCKED/);
      assert.match(en.error.body, /could not initiate the download/i);
      assert.equal(en.error.cleanupWarningHidden, true);
      assert.match(en.error.cleanupNote, /targetState: not_created/);
      assert.match(en.error.cleanupNote, /source file untouched/i);
      assert.equal(/possible_leftover|created_and_removed/.test(en.visibleText), false);

      assertNoDangerousFsaCalls({ dir, stats: uiStats }, "truthful-download-blocked-ui");
      assert.equal(dir.getEntryCount(), 0);
      await assertBlobFileIntact(file, 11, THREE_JPG_GOLDEN_SHA256, "truthful-download-blocked-file");
    } finally {
      ui.restore();
    }
  }
});

test("P1-02-SAVE-02 (R5): bounded Blob failures and cancellations always report not_created, never created_and_removed, in API and zh-CN/en UI", async () => {
  const { disguised } = loadThreeJpgFixture();

  // API write failure -> NOT_CREATED, never CREATED_AND_REMOVED.
  {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const sourceHandle = createSourceHandleProbe({ isSameEntry: () => false });
    const dir = createMockDirectory();
    const { env, stats } = createDirectorySaveEnv({ dir, sourceDisk: disk });
    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: disk.source,
          sourceHandle,
          inspection,
          suggestedName: "cleanup-write.bin",
          env,
          async revealOneLayer(_source, _inspection, sink) {
            await sink.write(new Uint8Array([0x01]));
            throw new Error("mock write failure");
          },
        }),
      (err) =>
        err instanceof LegacyV1Error &&
        err.code === SAVE_ERROR_CODE.WRITE_ERROR &&
        err.outcome === "error" &&
        err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
        err.targetState !== SAVE_TARGET_STATE.CREATED_AND_REMOVED &&
        err.cleanupVerified === true &&
        err.cleanedUp === true &&
        err.cleanupError === null &&
        err.abortError === null &&
        err.removeError === null &&
        err.noTargetCreated === true,
    );
    assertNoDangerousFsaCalls({ dir, stats }, "never-created-and-removed-api");
    assert.equal(dir.getEntryCount(), 0);
    disk.assertIntact("never-created-and-removed-api");
  }

  // API cancellation during reveal -> NOT_CREATED, never CREATED_AND_REMOVED.
  {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const controller = new AbortController();
    const sourceHandle = createSourceHandleProbe({ isSameEntry: () => false });
    const dir = createMockDirectory();
    const { env, stats } = createDirectorySaveEnv({ dir, sourceDisk: disk });
    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: disk.source,
          sourceHandle,
          inspection,
          suggestedName: "cleanup-cancel.bin",
          signal: controller.signal,
          env,
          onProgress(progress) {
            if (progress.phase === "restore-head") {
              controller.abort();
            }
          },
        }),
      (err) =>
        isAbortError(err) &&
        err.name === "AbortError" &&
        err.code === "ABORTED" &&
        err.outcome === "cancelled" &&
        err.cancelKind === "user-cancel" &&
        err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
        err.targetState !== SAVE_TARGET_STATE.CREATED_AND_REMOVED &&
        err.cleanupVerified === true &&
        err.cleanupError === null &&
        err.abortCompleted === false &&
        err.noTargetCreated === true,
    );
    assertNoDangerousFsaCalls({ dir, stats }, "never-created-and-removed-cancel");
    assert.equal(dir.getEntryCount(), 0);
    disk.assertIntact("never-created-and-removed-cancel");
  }

  // UI WRITE_ERROR outcome (returned by bridge) -> not_created note, no aborted-stream claim.
  {
    const dir = createMockDirectory();
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
    const errorOutcome = {
      ok: false,
      outcome: "error",
      code: "WRITE_ERROR",
      message: "mock write failure",
      targetState: SAVE_TARGET_STATE.NOT_CREATED,
      cleanupVerified: true,
      creationRequested: false,
      creationConfirmed: false,
      writableOpened: false,
      abortCompleted: false,
      removalConfirmed: false,
      abortError: null,
      removeError: null,
      cleanupError: null,
      targetName: "cleanup-write.bin",
    };
    await withPatchedSaveReveal(
      async () => errorOutcome,
      async () => {
        const ui = await mountRestorerUi({
          lang: "zh-CN",
          showDirectoryPicker: uiEnv.showDirectoryPicker,
          showSaveFilePicker: uiEnv.showSaveFilePicker,
          isSecureContext: true,
        });
        try {
          const file = new File([disguised], "three.bin.jpg", {
            type: "application/octet-stream",
          });
          await ui.selectViaInput(file);
          ui.setOutputName("cleanup-write.bin");
          assert.equal(await ui.save(), "error");
          const zh = ui.readPanels();
          assert.equal(zh.phase, "error");
          assert.equal(ui.get("cancelled-panel").hidden, true);
          assert.equal(zh.error.title, "还原过程中发生错误");
          assert.match(zh.error.body, /处理、写入或完成输出文件时发生错误/);
          assert.equal(zh.error.cleanupWarningHidden, true);
          assert.match(zh.error.cleanupNote, /targetState: not_created/);
          assert.equal(/created_and_removed/.test(zh.visibleText), false);
          assertNoWritableAbortClaim(zh.visibleText, "never-created-and-removed-ui-zh");

          const en = ui.toggleLanguage();
          assert.equal(en.phase, "error");
          assert.equal(ui.get("cancelled-panel").hidden, true);
          assert.equal(en.error.title, "Restore failed");
          assert.match(
            en.error.body,
            /An error occurred while preparing, writing, or finalizing the output file/,
          );
          assert.equal(en.error.cleanupWarningHidden, true);
          assert.match(en.error.cleanupNote, /targetState: not_created/);
          assert.equal(/created_and_removed/.test(en.visibleText), false);
          assertNoWritableAbortClaim(en.visibleText, "never-created-and-removed-ui-en");

          assertNoDangerousFsaCalls({ dir, stats: uiStats }, "never-created-and-removed-ui");
          assert.equal(dir.getEntryCount(), 0);
          await assertBlobFileIntact(file, 11, THREE_JPG_GOLDEN_SHA256, "never-created-and-removed-file");
        } finally {
          ui.restore();
        }
      },
    );
  }

  // UI cancellation during real bounded Blob reveal -> truthful Blob cancel panel.
  {
    const dir = createMockDirectory();
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
    const ui = await mountRestorerUi({
      lang: "zh-CN",
      showDirectoryPicker: uiEnv.showDirectoryPicker,
      showSaveFilePicker: uiEnv.showSaveFilePicker,
      isSecureContext: true,
    });
    try {
      const file = new File([disguised], "three.bin.jpg", {
        type: "application/octet-stream",
      });
      await ui.selectViaInput(file);
      ui.setOutputName("cleanup-cancel.bin");
      const savePromise = ui.save();
      ui.clickCancel();
      assert.equal(await savePromise, "cancelled");
      const zh = ui.readPanels();
      assert.equal(zh.phase, "cancelled");
      assert.equal(zh.cancelled.cleanupWarningHidden, true);
      assert.match(zh.cancelled.body, /已丢弃内存中的临时分块，未发起下载/);
      assert.equal(/created_and_removed/.test(zh.visibleText), false);
      assertNoWritableAbortClaim(zh.visibleText, "cancel-not-created-ui-zh");
      assertNoFalseCleanupClaims(zh.visibleText, "cancel-not-created-ui-zh");

      const en = ui.toggleLanguage();
      assert.equal(en.phase, "cancelled");
      assert.equal(en.cancelled.cleanupWarningHidden, true);
      assert.match(
        en.cancelled.body,
        /temporary in-memory chunks were discarded before downloading/i,
      );
      assert.equal(/created_and_removed/.test(en.visibleText), false);
      assertNoWritableAbortClaim(en.visibleText, "cancel-not-created-ui-en");
      assertNoFalseCleanupClaims(en.visibleText, "cancel-not-created-ui-en");

      assertNoDangerousFsaCalls({ dir, stats: uiStats }, "cancel-not-created-ui");
      assert.equal(dir.getEntryCount(), 0);
      await assertBlobFileIntact(file, 11, THREE_JPG_GOLDEN_SHA256, "cancel-not-created-file");
    } finally {
      ui.restore();
    }
  }
});

test("P1-02-SAVE-02 (R5): bounded Blob success delivers exact 3 B and 4236->4104->4096 outputs in API and zh-CN/en UI", async () => {
  const { original, disguised } = loadThreeJpgFixture();

  // API: 02-three-jpg 11 B disguised -> 3 B restored Blob download.
  {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const sourceHandle = createSourceHandleProbe({ isSameEntry: () => false });
    const dir = createMockDirectory();
    const { env, stats } = createDirectorySaveEnv({
      dir,
      sourceDisk: disk,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });
    const downloads = [];
    const result = await pickAndSaveReveal({
      source: disk.source,
      sourceHandle,
      inspection,
      suggestedName: "three-restored.bin",
      env,
      onTriggerDownload(blob, filename) {
        downloads.push({ blob, filename });
      },
    });

    assert.equal(result.ok, true);
    assert.equal(result.outcome, "download-initiated");
    assert.equal(result.mode, "blob-download-bounded");
    assert.equal(result.deliveryStatus, SAVE_DELIVERY_STATUS.DOWNLOAD_INITIATED);
    assert.equal(result.targetState, SAVE_TARGET_STATE.DOWNLOAD_INITIATED);
    assert.equal(result.cleanupVerified, true);
    assert.equal(result.creationRequested, false);
    assert.equal(result.writableOpened, false);
    assert.equal(result.bytesWritten, 3);
    assert.equal(result.outputSha256, THREE_JPG_SOURCE_SHA256);
    assert.equal(result.targetName, "three-restored.bin");
    assert.equal(result.outputName, "three-restored.bin");
    assert.equal(result.nameSource, "browser-managed");
    assert.equal(downloads.length, 1);
    const downloadedBytes = new Uint8Array(await downloads[0].blob.arrayBuffer());
    assert.equal(downloadedBytes.byteLength, 3);
    assert.equal(Buffer.from(downloadedBytes).equals(Buffer.from(original)), true);
    assertNoDangerousFsaCalls({ dir, stats }, "stream-success-3b-r5");
    assert.equal(dir.getEntryCount(), 0);
    disk.assertIntact("stream-success-3b-r5");
  }

  // API nested strict single-step: 4236 B -> 4104 B -> 4096 B via independent Blob downloads.
  const { golden, intermediate, inner } = loadNestedFixture();
  {
    const disk1 = createMockDiskFile(golden, "nested.bin.jpg.exe", {
      expectedLength: 4236,
      expectedSha256: NESTED_GOLDEN_SHA256,
    });
    const inspection1 = await inspectLegacyV1(disk1.source);
    assert.equal(inspection1.ok, true);
    assert.equal(inspection1.fileSize, 4236);
    assert.equal(inspection1.maskLength, 128);
    assert.equal(inspection1.originalLength, 4104);
    assert.equal(inspection1.savedHeadLength, 128);
    assert.equal(inspection1.tailStart, 4104);
    assert.equal(inspection1.confidence, "KNOWN_MASK");
    assert.equal(inspection1.recognizedMask, "EXE");

    const dir1 = createMockDirectory();
    const { env: env1, stats: stats1 } = createDirectorySaveEnv({
      dir: dir1,
      sourceDisk: disk1,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });
    const downloads1 = [];
    const layer1Handle = createSourceHandleProbe({
      name: "nested.bin.jpg.exe",
      isSameEntry: () => false,
    });
    const result1 = await pickAndSaveReveal({
      source: disk1.source,
      sourceHandle: layer1Handle,
      inspection: inspection1,
      suggestedName: "nested-layer1.bin",
      env: env1,
      onTriggerDownload(blob, filename) {
        downloads1.push({ blob, filename });
      },
    });
    assert.equal(result1.mode, "blob-download-bounded");
    assert.equal(result1.targetState, SAVE_TARGET_STATE.DOWNLOAD_INITIATED);
    assert.equal(result1.bytesWritten, 4104);
    assert.equal(result1.outputSha256, NESTED_INTERMEDIATE_SHA256);
    assert.equal(downloads1.length, 1);
    const layer1Bytes = new Uint8Array(await downloads1[0].blob.arrayBuffer());
    assert.equal(layer1Bytes.byteLength, 4104);
    assert.equal(Buffer.from(layer1Bytes).equals(Buffer.from(intermediate)), true);
    assert.equal(Buffer.from(layer1Bytes).equals(Buffer.from(inner)), false);
    assert.equal(cryptoHash(layer1Bytes), NESTED_INTERMEDIATE_SHA256);
    assertNoDangerousFsaCalls({ dir: dir1, stats: stats1 }, "nested-layer1-api-r5");
    assert.equal(dir1.getEntryCount(), 0);
    disk1.assertIntact("nested-layer1-api-r5");

    const disk2 = createMockDiskFile(layer1Bytes, "nested.bin.jpg", {
      expectedLength: 4104,
      expectedSha256: NESTED_INTERMEDIATE_SHA256,
    });
    const inspection2 = await inspectLegacyV1(disk2.source);
    assert.equal(inspection2.ok, true);
    assert.equal(inspection2.fileSize, 4104);
    assert.equal(inspection2.maskLength, 4);
    assert.equal(inspection2.originalLength, 4096);
    assert.equal(inspection2.savedHeadLength, 4);
    assert.equal(inspection2.tailStart, 4096);
    assert.equal(inspection2.confidence, "KNOWN_MASK");
    assert.equal(inspection2.recognizedMask, "JPG");

    const dir2 = createMockDirectory();
    const { env: env2, stats: stats2 } = createDirectorySaveEnv({
      dir: dir2,
      sourceDisk: disk2,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });
    const downloads2 = [];
    const layer2Handle = createSourceHandleProbe({
      name: "nested.bin.jpg",
      isSameEntry: () => false,
    });
    const result2 = await pickAndSaveReveal({
      source: disk2.source,
      sourceHandle: layer2Handle,
      inspection: inspection2,
      suggestedName: "nested-layer2.bin",
      env: env2,
      onTriggerDownload(blob, filename) {
        downloads2.push({ blob, filename });
      },
    });
    assert.equal(result2.mode, "blob-download-bounded");
    assert.equal(result2.targetState, SAVE_TARGET_STATE.DOWNLOAD_INITIATED);
    assert.equal(result2.bytesWritten, 4096);
    assert.equal(result2.outputSha256, NESTED_INNER_SHA256);
    assert.equal(downloads2.length, 1);
    const layer2Bytes = new Uint8Array(await downloads2[0].blob.arrayBuffer());
    assert.equal(layer2Bytes.byteLength, 4096);
    assert.equal(Buffer.from(layer2Bytes).equals(Buffer.from(inner)), true);
    assert.equal(cryptoHash(layer2Bytes), NESTED_INNER_SHA256);
    assertNoDangerousFsaCalls({ dir: dir2, stats: stats2 }, "nested-layer2-api-r5");
    assert.equal(dir2.getEntryCount(), 0);
    disk2.assertIntact("nested-layer2-api-r5");
  }

  // UI: 02-three-jpg success panel in zh-CN and en (bounded Blob download copy).
  {
    const uiDir = createMockDirectory();
    const uiDisk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({
      dir: uiDir,
      sourceDisk: uiDisk,
    });
    const ui = await mountRestorerUi({
      lang: "zh-CN",
      showDirectoryPicker: uiEnv.showDirectoryPicker,
      showSaveFilePicker: uiEnv.showSaveFilePicker,
      isSecureContext: true,
    });
    try {
      const file = new File([disguised], "three.bin.jpg", {
        type: "application/octet-stream",
      });
      await ui.selectViaInput(file);
      ui.setOutputName("three-restored.bin");
      assert.equal(await ui.save(), "success");
      const zh = ui.readPanels();
      assert.equal(zh.phase, "success");
      assert.equal(zh.success.title, "已发起单层下载");
      assert.match(zh.success.subtitle, /实际保存结果请在浏览器下载记录中核对/);
      assert.match(zh.success.subtitle, /源文件未被修改/);
      assert.equal(zh.success.directoryHidden, true);
      assert.match(zh.success.outputName, /three-restored\.bin（最终保存名以浏览器下载管理器为准）/);
      assert.equal(zh.success.outputBytes, "3 字节");
      assert.equal(zh.success.shaValue, THREE_JPG_SOURCE_SHA256);
      assert.match(zh.success.saveMode, /有界浏览器下载（上限 256 MiB）/);
      const en = ui.toggleLanguage();
      assert.equal(en.phase, "success");
      assert.equal(en.success.title, "Single-layer download initiated");
      assert.match(en.success.subtitle, /verify the saved file in your browser downloads/i);
      assert.match(en.success.subtitle, /source file was not modified/i);
      assert.equal(en.success.directoryHidden, true);
      assert.match(en.success.outputName, /three-restored\.bin \(final name controlled by browser\)/);
      assert.equal(en.success.outputBytes, "3 bytes");
      assert.equal(en.success.shaValue, THREE_JPG_SOURCE_SHA256);
      assert.match(en.success.saveMode, /Bounded Browser Download \(max 256 MiB\)/);
      assertNoDangerousFsaCalls({ dir: uiDir, stats: uiStats }, "stream-success-3b-ui-r5");
      assert.equal(uiDir.getEntryCount(), 0);
      uiDisk.assertIntact("stream-success-3b-ui-r5");
      await assertBlobFileIntact(file, 11, THREE_JPG_GOLDEN_SHA256, "stream-success-3b-file-r5");
    } finally {
      ui.restore();
    }
  }

  // UI: nested layer 1 (4,104 B) and layer 2 (4,096 B) success panels in zh-CN and en.
  for (const layer of [
    {
      label: "nested-ui-layer1-r5",
      inputBytes: golden,
      inputName: "nested.bin.jpg.exe",
      inputLength: 4236,
      inputSha: NESTED_GOLDEN_SHA256,
      outputName: "nested-layer1.bin",
      outputLength: 4104,
      outputSha: NESTED_INTERMEDIATE_SHA256,
      displayBytesZh: "4,104 字节",
      displayBytesEn: "4,104 bytes",
    },
    {
      label: "nested-ui-layer2-r5",
      inputBytes: intermediate,
      inputName: "nested.bin.jpg",
      inputLength: 4104,
      inputSha: NESTED_INTERMEDIATE_SHA256,
      outputName: "nested-layer2.bin",
      outputLength: 4096,
      outputSha: NESTED_INNER_SHA256,
      displayBytesZh: "4,096 字节",
      displayBytesEn: "4,096 bytes",
    },
  ]) {
    const uiDir = createMockDirectory();
    const uiDisk = createMockDiskFile(layer.inputBytes, layer.inputName, {
      expectedLength: layer.inputLength,
      expectedSha256: layer.inputSha,
    });
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({
      dir: uiDir,
      sourceDisk: uiDisk,
    });
    const ui = await mountRestorerUi({
      lang: "zh-CN",
      showDirectoryPicker: uiEnv.showDirectoryPicker,
      showSaveFilePicker: uiEnv.showSaveFilePicker,
      isSecureContext: true,
    });
    try {
      const file = new File([layer.inputBytes], layer.inputName, {
        type: "application/octet-stream",
      });
      await ui.selectViaInput(file);
      ui.setOutputName(layer.outputName);
      assert.equal(await ui.save(), "success", layer.label);
      const zh = ui.readPanels();
      assert.equal(zh.phase, "success", layer.label);
      assert.equal(zh.success.title, "已发起单层下载", layer.label);
      assert.match(zh.success.outputName, new RegExp(layer.outputName), layer.label);
      assert.match(zh.success.outputBytes, new RegExp(layer.displayBytesZh), layer.label);
      assert.equal(zh.success.shaValue, layer.outputSha, layer.label);
      assert.equal(zh.success.directoryHidden, true, layer.label);
      const en = ui.toggleLanguage();
      assert.equal(en.phase, "success", layer.label);
      assert.equal(en.success.title, "Single-layer download initiated", layer.label);
      assert.match(en.success.outputBytes, new RegExp(layer.displayBytesEn), layer.label);
      assert.equal(en.success.shaValue, layer.outputSha, layer.label);
      assert.equal(en.success.directoryHidden, true, layer.label);
      assertNoDangerousFsaCalls({ dir: uiDir, stats: uiStats }, layer.label);
      assert.equal(uiDir.getEntryCount(), 0, layer.label);
      uiDisk.assertIntact(layer.label);
      await assertBlobFileIntact(
        file,
        layer.inputLength,
        layer.inputSha,
        `${layer.label}-file`,
      );
    } finally {
      ui.restore();
    }
  }
});

test("P1-02-SAVE-02: bounded Blob fallback preserves download-initiated, DOWNLOAD_BLOCKED, and limit refusal", async () => {
  const { original, disguised } = loadThreeJpgFixture();

  // API: download-initiated with hostile directory/file pickers mounted (zero calls).
  {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const dir = createMockDirectory();
    const { env, stats } = createDirectorySaveEnv({
      dir,
      sourceDisk: disk,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });
    assert.equal(detectSaveCapabilities(env).mode, "blob-download-bounded");
    const downloads = [];
    const result = await pickAndSaveReveal({
      source: disk.source,
      inspection,
      suggestedName: "three-restored.bin",
      env,
      onTriggerDownload(blob, filename) {
        downloads.push({ blob, filename });
      },
    });
    assert.equal(result.ok, true);
    assert.equal(result.outcome, "download-initiated");
    assert.equal(result.mode, "blob-download-bounded");
    assert.equal(result.deliveryStatus, SAVE_DELIVERY_STATUS.DOWNLOAD_INITIATED);
    assert.equal(result.targetState, SAVE_TARGET_STATE.DOWNLOAD_INITIATED);
    assert.equal(result.cleanupVerified, true);
    assert.equal(result.bytesWritten, 3);
    assert.equal(result.outputSha256, THREE_JPG_SOURCE_SHA256);
    assert.equal(result.downgradedFromStreaming, false);
    assert.equal(result.streamingDisabledReason, "no-atomic-exclusive-create");
    assertNoDangerousFsaCalls({ dir, stats }, "fallback-download-api-r5");
    assert.equal(stats.showSaveFilePickerCalls, 0);
    assert.equal(dir.getEntryCount(), 0);
    assert.equal(downloads.length, 1);
    const downloaded = new Uint8Array(await downloads[0].blob.arrayBuffer());
    assert.equal(Buffer.from(downloaded).equals(Buffer.from(original)), true);
    disk.assertIntact("fallback-download-api-r5");
  }

  // API: DOWNLOAD_BLOCKED preserves exact error code and targetState.
  for (const { label, trigger } of [
    {
      label: "fallback-callback-throws",
      trigger() {
        throw new Error("download blocked by test");
      },
    },
    {
      label: "fallback-callback-false",
      trigger() {
        return false;
      },
    },
    {
      label: "fallback-callback-initiated-false",
      trigger() {
        return { initiated: false };
      },
    },
  ]) {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const dir = createMockDirectory();
    const { env, stats } = createDirectorySaveEnv({
      dir,
      sourceDisk: disk,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });
    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: disk.source,
          inspection,
          suggestedName: "three-restored.bin",
          env,
          onTriggerDownload: trigger,
        }),
      (err) =>
        err instanceof LegacyV1Error &&
        err.code === SAVE_ERROR_CODE.DOWNLOAD_BLOCKED &&
        err.messageKey === "errorCodes.DOWNLOAD_BLOCKED" &&
        err.outcome === "error" &&
        err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
        err.cleanupVerified === true &&
        err.cleanedUp === true &&
        err.cleanupError === null &&
        err.noTargetCreated === true &&
        err.creationRequested === false &&
        err.writableOpened === false,
    );
    assertNoDangerousFsaCalls({ dir, stats }, label);
    assert.equal(stats.showSaveFilePickerCalls, 0, label);
    assert.equal(dir.getEntryCount(), 0, label);
    disk.assertIntact(label);
  }

  // API: EXCEEDS_BLOB_FALLBACK_LIMIT refuses before reveal/download.
  {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const dir = createMockDirectory();
    const { env, stats } = createDirectorySaveEnv({
      dir,
      sourceDisk: disk,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });
    let revealCalls = 0;
    let downloadCalls = 0;
    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: disk.source,
          inspection: makeOversizedInspection(inspection),
          suggestedName: "too-large.bin",
          env,
          async revealOneLayer() {
            revealCalls += 1;
            return { bytesWritten: 0, outputSha256: "" };
          },
          onTriggerDownload() {
            downloadCalls += 1;
          },
        }),
      (err) =>
        err instanceof LegacyV1Error &&
        err.code === SAVE_ERROR_CODE.EXCEEDS_BLOB_FALLBACK_LIMIT &&
        err.messageKey === "errorCodes.EXCEEDS_BLOB_FALLBACK_LIMIT" &&
        err.reason === "bounded-blob-only" &&
        err.outcome === "error" &&
        err.details &&
        err.details.reason === "bounded-blob-only" &&
        err.details.streamingDisabledReason === "no-atomic-exclusive-create" &&
        err.details.maxBlobFallbackBytes === MAX_BLOB_FALLBACK_BYTES &&
        err.details.originalLength === MAX_BLOB_FALLBACK_BYTES + 1 &&
        err.details.downgradedFromStreaming === false &&
        err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
        err.cleanupVerified === true &&
        err.cleanedUp === true &&
        err.noTargetCreated === true,
    );
    assert.equal(revealCalls, 0);
    assert.equal(downloadCalls, 0);
    assertNoDangerousFsaCalls({ dir, stats }, "fallback-limit-api-r5");
    assert.equal(stats.showSaveFilePickerCalls, 0);
    assert.equal(dir.getEntryCount(), 0);
    disk.assertIntact("fallback-limit-api-r5");
  }

  // UI: download-initiated success renders truthful zh-CN / en download copy.
  {
    const uiDisk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const uiDir = createMockDirectory();
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({
      dir: uiDir,
      sourceDisk: uiDisk,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });
    const ui = await mountRestorerUi({
      lang: "zh-CN",
      showDirectoryPicker: uiEnv.showDirectoryPicker,
      showSaveFilePicker: uiEnv.showSaveFilePicker,
      isSecureContext: true,
    });
    try {
      const file = new File([disguised], "three.bin.jpg", {
        type: "application/octet-stream",
      });
      await ui.selectViaInput(file);
      ui.setOutputName("three-restored.bin");
      assert.equal(await ui.save(), "success");
      const zh = ui.readPanels();
      assert.equal(zh.phase, "success");
      assert.equal(zh.success.title, "已发起单层下载");
      assert.match(zh.success.subtitle, /实际保存结果请在浏览器下载记录中核对/);
      assert.match(zh.success.subtitle, /源文件未被修改/);
      assert.equal(zh.success.directoryHidden, true);
      assert.match(zh.success.outputName, /浏览器下载管理器为准/);
      assert.match(zh.success.saveMode, /有界浏览器下载（上限 256 MiB）/);
      assert.equal(zh.success.shaValue, THREE_JPG_SOURCE_SHA256);
      assert.match(zh.success.shaCaveat, /仅对应本次生成并尝试发起下载的输出字节/);
      assert.equal(zh.success.outputBytes, "3 字节");
      const en = ui.toggleLanguage();
      assert.equal(en.phase, "success");
      assert.equal(en.success.title, "Single-layer download initiated");
      assert.match(en.success.subtitle, /verify the saved file in your browser downloads/i);
      assert.match(en.success.subtitle, /source file was not modified/i);
      assert.equal(en.success.directoryHidden, true);
      assert.match(en.success.outputName, /final name controlled by browser/i);
      assert.match(en.success.saveMode, /Bounded Browser Download \(max 256 MiB\)/);
      assert.equal(en.success.shaValue, THREE_JPG_SOURCE_SHA256);
      assert.equal(en.success.outputBytes, "3 bytes");
      assertNoDangerousFsaCalls({ dir: uiDir, stats: uiStats }, "fallback-download-ui-r5");
      assert.equal(uiStats.showSaveFilePickerCalls, 0);
      assert.equal(uiDir.getEntryCount(), 0);
      assert.ok(ui.capturedLongTimeouts.includes(60000));
      uiDisk.assertIntact("fallback-download-ui-r5");
      await assertBlobFileIntact(
        file,
        11,
        THREE_JPG_GOLDEN_SHA256,
        "fallback-download-ui-file-r5",
      );
    } finally {
      ui.restore();
    }
  }

  // UI: DOWNLOAD_BLOCKED renders truthful error/cleanup copy in zh-CN and en.
  {
    const uiDisk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const uiDir = createMockDirectory();
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({
      dir: uiDir,
      sourceDisk: uiDisk,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });
    const ui = await mountRestorerUi({
      lang: "zh-CN",
      showDirectoryPicker: uiEnv.showDirectoryPicker,
      showSaveFilePicker: uiEnv.showSaveFilePicker,
      isSecureContext: true,
    });
    try {
      const file = new File([disguised], "three.bin.jpg", {
        type: "application/octet-stream",
      });
      await ui.selectViaInput(file);
      ui.setOutputName("three-restored.bin");
      ui.setAnchorFactory((anchor) => {
        anchor.click = () => false;
      });
      assert.equal(await ui.save(), "error");
      const zh = ui.readPanels();
      assert.equal(zh.phase, "error");
      assert.match(zh.error.title, /DOWNLOAD_BLOCKED/);
      assert.match(zh.error.body, /浏览器未能发起下载/);
      assert.equal(zh.error.cleanupWarningHidden, true);
      assert.match(zh.error.cleanupNote, /targetState: not_created/);
      assert.match(zh.error.cleanupNote, /源文件未受影响/);
      const en = ui.toggleLanguage();
      assert.equal(en.phase, "error");
      assert.match(en.error.title, /DOWNLOAD_BLOCKED/);
      assert.match(en.error.body, /could not initiate the download/i);
      assert.equal(en.error.cleanupWarningHidden, true);
      assert.match(en.error.cleanupNote, /targetState: not_created/);
      assert.match(en.error.cleanupNote, /source file untouched/i);
      assertNoDangerousFsaCalls({ dir: uiDir, stats: uiStats }, "fallback-blocked-ui-r5");
      assert.equal(uiDir.getEntryCount(), 0);
      uiDisk.assertIntact("fallback-blocked-ui-r5");
      await assertBlobFileIntact(
        file,
        11,
        THREE_JPG_GOLDEN_SHA256,
        "fallback-blocked-ui-file-r5",
      );
    } finally {
      ui.restore();
    }
  }

  // UI: oversized hashed input shows the bounded-download refusal warning in R5 copy.
  {
    const oversizedOriginalLength = MAX_BLOB_FALLBACK_BYTES + 1;
    const virtualFile = createVirtualSource({
      size: oversizedOriginalLength + 8,
      name: "too-large.bin.jpg",
      overlays: [
        { offset: 0, bytes: JPG_HEADER_BYTES },
        {
          offset: oversizedOriginalLength + 4,
          bytes: trailerBytes(4),
        },
      ],
    });
    const uiDir = createMockDirectory();
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({
      dir: uiDir,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });
    const ui = await mountRestorerUi({
      lang: "zh-CN",
      showDirectoryPicker: uiEnv.showDirectoryPicker,
      showSaveFilePicker: uiEnv.showSaveFilePicker,
      isSecureContext: true,
    });
    try {
      assert.equal(await ui.selectViaInput(virtualFile), "ready");
      const zh = ui.readPanels();
      assert.equal(zh.phase, "ready");
      assert.equal(zh.blobLimit.hidden, false);
      assert.match(zh.blobLimit.body, /256 MiB/);
      assert.match(zh.blobLimit.body, /已超出上限/);
      assert.match(zh.blobLimit.body, /已拒绝处理/);
      assert.match(zh.blobLimit.body, /已停用/);
      assert.equal(zh.blobLimit.saveButtonDisabled, true);
      assert.match(zh.blobLimit.saveButtonText, /超出 256 MiB 下载上限/);
      assert.match(zh.inspect.saveMode, /有界浏览器下载（上限 256 MiB）/);
      const en = ui.toggleLanguage();
      assert.equal(en.phase, "ready");
      assert.equal(en.blobLimit.hidden, false);
      assert.match(en.blobLimit.body, /256 MiB/);
      assert.match(en.blobLimit.body, /exceeds this cap/i);
      assert.match(en.blobLimit.body, /refused/i);
      assert.match(en.blobLimit.body, /disabled/i);
      assert.equal(en.blobLimit.saveButtonDisabled, true);
      assert.match(en.blobLimit.saveButtonText, /Exceeds 256 MiB download cap/);
      assert.match(en.inspect.saveMode, /Bounded Browser Download \(max 256 MiB\)/);
      assertNoDangerousFsaCalls({ dir: uiDir, stats: uiStats }, "oversized-ui-warning-r5");
      assert.equal(uiDir.getEntryCount(), 0);
    } finally {
      ui.restore();
    }
  }
});

function settlePromise(promise) {
  return promise.then(
    (value) => ({ ok: true, value }),
    (error) => ({ ok: false, error }),
  );
}

test("SAVE-01-R5-01: legacy non-atomic probe+create overwrites 3 B with 4 B under concurrency; R5 bounded Blob keeps 3 B and 4 B independent with zero dangerous API calls", async () => {
  const three = loadThreeJpgFixture();
  const four = loadFourMovFixture();

  // Retired R4 candidate failure reproduction: both getFileHandle({create:false}) preflights
  // see "absent"; A writes 3 B; B's separate create:true reuses the same entry and overwrites it.
  {
    const dir = createMockDirectory();
    const barrier = createBarrier(2);
    const aDone = createDeferred();

    const aPromise = legacyDirectorySave({
      dir,
      targetName: "shared.bin",
      bytes: three.original,
      hooks: {
        async afterProbe() {
          barrier.arrive();
          await barrier.wait();
        },
      },
    });
    const bPromise = legacyDirectorySave({
      dir,
      targetName: "shared.bin",
      bytes: four.original,
      hooks: {
        async afterProbe() {
          barrier.arrive();
          await barrier.wait();
          await aDone.promise;
        },
      },
    });

    const aResult = await aPromise;
    assert.equal(aResult.ok, true);
    assert.equal(dir.counters.probeCalls, 2, "both legacy preflights must have run");
    assertDirEntryBytes(
      dir,
      "shared.bin",
      three.original,
      THREE_JPG_SOURCE_SHA256,
      "save-01-r5-01-legacy-A-completed",
    );

    aDone.release();
    const bResult = await bPromise;
    assert.equal(bResult.ok, true);
    assert.equal(dir.counters.createTrueCalls, 2, "second create:true reuses existing entry");
    assert.equal(dir.counters.createWritableCalls, 2);
    assert.equal(dir.counters.writeCalls, 2);
    assert.equal(dir.counters.closeCalls, 2);
    assert.equal(dir.counters.removeEntryCalls, 0);
    assertDirEntryBytes(
      dir,
      "shared.bin",
      four.original,
      FOUR_MOV_SOURCE_SHA256,
      "save-01-r5-01-legacy-overwrite",
    );
    assert.equal(
      Buffer.from(dir.getEntry("shared.bin").bytes).equals(Buffer.from(three.original)),
      false,
      "legacy race must overwrite the completed 3 B artifact with 4 B",
    );
  }

  // R5 production implementation: two independent tasks target the same name, host mounts
  // both dangerous pickers, seeded directory artifacts and both sources stay untouched.
  {
    const existingArtifact = deterministicBytes(12, 0x1212);
    const existingSha = cryptoHash(existingArtifact);
    const otherArtifact = deterministicBytes(6, 0x3434);
    const otherSha = cryptoHash(otherArtifact);
    const dir = createMockDirectory({
      initialEntries: {
        "shared.bin": existingArtifact,
        "other-output.bin": otherArtifact,
      },
    });
    const diskA = createMockDiskFile(three.disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const diskB = createMockDiskFile(four.disguised, "four.bin.mov", {
      expectedLength: 12,
      expectedSha256: FOUR_MOV_GOLDEN_SHA256,
    });
    const inspectionA = await inspectThreeJpg(diskA);
    const inspectionB = await inspectLegacyV1(diskB.source);
    assert.equal(inspectionB.ok, true);
    assert.equal(inspectionB.originalLength, 4);
    assert.equal(inspectionB.confidence, "KNOWN_MASK");
    assert.equal(inspectionB.recognizedMask, "MOV");

    const { env: envA, stats: statsA } = createDirectorySaveEnv({
      dir,
      sourceDisk: diskA,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });
    const { env: envB, stats: statsB } = createDirectorySaveEnv({
      dir,
      sourceDisk: diskB,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });
    const downloadsA = [];
    const downloadsB = [];

    const [resultA, resultB] = await Promise.all([
      pickAndSaveReveal({
        source: diskA.source,
        sourceHandle: null,
        inspection: inspectionA,
        suggestedName: "shared.bin",
        env: envA,
        onTriggerDownload(blob, filename) {
          downloadsA.push({ blob, filename });
        },
      }),
      pickAndSaveReveal({
        source: diskB.source,
        sourceHandle: undefined,
        inspection: inspectionB,
        suggestedName: "shared.bin",
        env: envB,
        onTriggerDownload(blob, filename) {
          downloadsB.push({ blob, filename });
        },
      }),
    ]);

    assert.equal(resultA.ok, true);
    assert.equal(resultA.mode, "blob-download-bounded");
    assert.equal(resultA.deliveryStatus, SAVE_DELIVERY_STATUS.DOWNLOAD_INITIATED);
    assert.equal(resultA.targetState, SAVE_TARGET_STATE.DOWNLOAD_INITIATED);
    assert.equal(resultA.cleanupVerified, true);
    assert.equal(resultA.creationRequested, false);
    assert.equal(resultA.writableOpened, false);
    assert.equal(resultA.bytesWritten, 3);
    assert.equal(resultA.outputSha256, THREE_JPG_SOURCE_SHA256);

    assert.equal(resultB.ok, true);
    assert.equal(resultB.mode, "blob-download-bounded");
    assert.equal(resultB.deliveryStatus, SAVE_DELIVERY_STATUS.DOWNLOAD_INITIATED);
    assert.equal(resultB.targetState, SAVE_TARGET_STATE.DOWNLOAD_INITIATED);
    assert.equal(resultB.cleanupVerified, true);
    assert.equal(resultB.creationRequested, false);
    assert.equal(resultB.writableOpened, false);
    assert.equal(resultB.bytesWritten, 4);
    assert.equal(resultB.outputSha256, FOUR_MOV_SOURCE_SHA256);

    assert.equal(downloadsA.length, 1);
    assert.equal(downloadsA[0].filename, "shared.bin");
    assert.equal(downloadsA[0].blob.size, 3);
    const bytesA = new Uint8Array(await downloadsA[0].blob.arrayBuffer());
    assert.equal(bytesA.byteLength, 3);
    assert.equal(Buffer.from(bytesA).equals(Buffer.from(three.original)), true);
    assert.equal(cryptoHash(bytesA), THREE_JPG_SOURCE_SHA256);

    assert.equal(downloadsB.length, 1);
    assert.equal(downloadsB[0].filename, "shared.bin");
    assert.equal(downloadsB[0].blob.size, 4);
    const bytesB = new Uint8Array(await downloadsB[0].blob.arrayBuffer());
    assert.equal(bytesB.byteLength, 4);
    assert.equal(Buffer.from(bytesB).equals(Buffer.from(four.original)), true);
    assert.equal(cryptoHash(bytesB), FOUR_MOV_SOURCE_SHA256);
    assert.notEqual(downloadsA[0].blob.size, downloadsB[0].blob.size);

    assert.equal(
      statsA.showDirectoryPickerCalls + statsB.showDirectoryPickerCalls,
      0,
      "showDirectoryPicker calls must be 0 for both R5 tasks",
    );
    assert.equal(
      statsA.showSaveFilePickerCalls + statsB.showSaveFilePickerCalls,
      0,
      "showSaveFilePicker calls must be 0 for both R5 tasks",
    );
    assert.equal(dir.counters.getFileHandleCalls.length, 0, "getFileHandle calls must be 0");
    assert.equal(dir.counters.createWritableCalls, 0, "createWritable calls must be 0");
    assert.equal(dir.counters.removeEntryCalls, 0, "removeEntry calls must be 0");
    assertNoDangerousFsaCalls({ dir, stats: statsA }, "save-01-r5-01-A");
    assertNoDangerousFsaCalls({ dir, stats: statsB }, "save-01-r5-01-B");

    assert.equal(dir.getEntryCount(), 2);
    assertDirEntryBytes(
      dir,
      "shared.bin",
      existingArtifact,
      existingSha,
      "save-01-r5-01-existing-shared",
    );
    assertDirEntryBytes(
      dir,
      "other-output.bin",
      otherArtifact,
      otherSha,
      "save-01-r5-01-existing-other",
    );
    diskA.assertIntact("save-01-r5-01-source-A");
    diskB.assertIntact("save-01-r5-01-source-B");
  }
});

test("SAVE-01-R5-02: legacy named removeEntry deletes completed 3 B artifact when later task cancels or fails; R5 never calls removeEntry and preserves completed artifact", async () => {
  const three = loadThreeJpgFixture();
  const four = loadFourMovFixture();

  // Retired R4 failure A: B cancels after getFileHandle({create:true}) but before opening a
  // writable stream; by-name removeEntry deletes A's already-completed 3 B artifact.
  {
    const dir = createMockDirectory();
    const barrier = createBarrier(2);
    const aDone = createDeferred();
    const controller = new AbortController();
    const aPromise = legacyDirectorySave({
      dir,
      targetName: "shared.bin",
      bytes: three.original,
      hooks: {
        async afterProbe() {
          barrier.arrive();
          await barrier.wait();
        },
      },
    });
    const bSettled = settlePromise(
      legacyDirectorySave({
        dir,
        targetName: "shared.bin",
        bytes: four.original,
        signal: controller.signal,
        hooks: {
          async afterProbe() {
            barrier.arrive();
            await barrier.wait();
            await aDone.promise;
          },
          afterCreate() {
            controller.abort();
          },
        },
      }),
    );
    const aResult = await aPromise;
    assert.equal(aResult.ok, true);
    assertDirEntryBytes(
      dir,
      "shared.bin",
      three.original,
      THREE_JPG_SOURCE_SHA256,
      "save-01-r5-02-legacy-A-complete",
    );
    aDone.release();
    const bResult = await bSettled;
    assert.equal(bResult.ok, false);
    assert.equal(isAbortError(bResult.error), true);
    assert.equal(
      dir.hasEntry("shared.bin"),
      false,
      "legacy B cleanup removeEntry by name must delete A's completed 3 B artifact",
    );
    assert.equal(dir.counters.createTrueCalls, 2);
    assert.equal(dir.counters.createWritableCalls, 1, "only A opened a writable stream");
    assert.equal(dir.counters.removeEntryCalls, 1);
  }

  // Retired R4 failure B: B reuses A's existing entry via create:true, createWritable() throws,
  // and by-name removeEntry deletes A's completed 3 B artifact.
  {
    const dir = createMockDirectory();
    const barrier = createBarrier(2);
    const aDone = createDeferred();
    const aPromise = legacyDirectorySave({
      dir,
      targetName: "shared.bin",
      bytes: three.original,
      hooks: {
        async afterProbe() {
          barrier.arrive();
          await barrier.wait();
        },
      },
    });
    const bSettled = settlePromise(
      legacyDirectorySave({
        dir,
        targetName: "shared.bin",
        bytes: four.original,
        hooks: {
          async afterProbe() {
            barrier.arrive();
            await barrier.wait();
            await aDone.promise;
          },
          async openWritable() {
            throw new Error("mock createWritable failure");
          },
        },
      }),
    );
    const aResult = await aPromise;
    assert.equal(aResult.ok, true);
    assertDirEntryBytes(
      dir,
      "shared.bin",
      three.original,
      THREE_JPG_SOURCE_SHA256,
      "save-01-r5-02-legacy-A-complete-open-fail",
    );
    aDone.release();
    const bResult = await bSettled;
    assert.equal(bResult.ok, false);
    assert.match(bResult.error.message, /mock createWritable failure/);
    assert.equal(
      dir.hasEntry("shared.bin"),
      false,
      "legacy B open-stream failure cleanup must delete A's completed 3 B artifact",
    );
    assert.equal(dir.counters.createTrueCalls, 2);
    assert.equal(dir.counters.createWritableCalls, 1);
    assert.equal(dir.counters.removeEntryCalls, 1);
  }

  // R5 production implementation: seeded A artifact stays intact, B cancellation and B
  // download failure never invoke showDirectoryPicker/getFileHandle/createWritable/removeEntry.
  {
    const seededA = Uint8Array.from(three.original);
    const seededASha = cryptoHash(seededA);
    const dir = createMockDirectory({
      initialEntries: { "shared.bin": seededA },
    });
    const diskA = createMockDiskFile(three.disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const diskB = createMockDiskFile(four.disguised, "four.bin.mov", {
      expectedLength: 12,
      expectedSha256: FOUR_MOV_GOLDEN_SHA256,
    });
    const inspectionA = await inspectThreeJpg(diskA);
    const inspectionB = await inspectLegacyV1(diskB.source);
    assert.equal(inspectionB.ok, true);
    const { env: envA, stats: statsA } = createDirectorySaveEnv({
      dir,
      sourceDisk: diskA,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });
    const { env: envB, stats: statsB } = createDirectorySaveEnv({
      dir,
      sourceDisk: diskB,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });
    const downloadsA = [];
    const resultA = await pickAndSaveReveal({
      source: diskA.source,
      sourceHandle: null,
      inspection: inspectionA,
      suggestedName: "shared.bin",
      env: envA,
      onTriggerDownload(blob, filename) {
        downloadsA.push({ blob, filename });
      },
    });
    assert.equal(resultA.ok, true);
    assert.equal(resultA.mode, "blob-download-bounded");
    assert.equal(resultA.bytesWritten, 3);
    assert.equal(resultA.outputSha256, THREE_JPG_SOURCE_SHA256);
    assert.equal(downloadsA.length, 1);
    const bytesA = new Uint8Array(await downloadsA[0].blob.arrayBuffer());
    assert.equal(Buffer.from(bytesA).equals(Buffer.from(three.original)), true);

    let downloadCallsB = 0;
    const cancelledController = new AbortController();
    cancelledController.abort();
    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: diskB.source,
          sourceHandle: undefined,
          inspection: inspectionB,
          suggestedName: "shared.bin",
          signal: cancelledController.signal,
          env: envB,
          onTriggerDownload() {
            downloadCallsB += 1;
          },
        }),
      (err) =>
        isAbortError(err) &&
        err.name === "AbortError" &&
        err.code === "ABORTED" &&
        err.outcome === "cancelled" &&
        err.cancelKind === "user-cancel" &&
        err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
        err.cleanupVerified === true &&
        err.noTargetCreated === true &&
        err.writableOpened === false,
    );

    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: diskB.source,
          sourceHandle: undefined,
          inspection: inspectionB,
          suggestedName: "shared.bin",
          env: envB,
          onTriggerDownload() {
            downloadCallsB += 1;
            throw new Error("mock download open failure");
          },
        }),
      (err) =>
        err instanceof LegacyV1Error &&
        err.code === SAVE_ERROR_CODE.DOWNLOAD_BLOCKED &&
        err.outcome === "error" &&
        err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
        err.cleanupVerified === true &&
        err.noTargetCreated === true &&
        err.writableOpened === false,
    );
    assert.equal(downloadCallsB, 1, "only the failing B download trigger was attempted");

    assert.equal(
      statsA.showDirectoryPickerCalls + statsB.showDirectoryPickerCalls,
      0,
      "showDirectoryPicker=0",
    );
    assert.equal(dir.counters.getFileHandleCalls.length, 0, "getFileHandle=0");
    assert.equal(dir.counters.createWritableCalls, 0, "createWritable=0");
    assert.equal(dir.counters.removeEntryCalls, 0, "removeEntry=0");
    assertNoDangerousFsaCalls({ dir, stats: statsA }, "save-01-r5-02-A");
    assertNoDangerousFsaCalls({ dir, stats: statsB }, "save-01-r5-02-B");
    assert.equal(dir.getEntryCount(), 1);
    assertDirEntryBytes(
      dir,
      "shared.bin",
      seededA,
      seededASha,
      "save-01-r5-02-preserved-A-artifact",
    );
    diskA.assertIntact("save-01-r5-02-source-A");
    diskB.assertIntact("save-01-r5-02-source-B");
  }
});

test("SAVE-01-R5-03: legacy cleanup removeEntry deletes replaced same-name file; R5 never calls removeEntry and replacement stays intact", async () => {
  const three = loadThreeJpgFixture();
  const replacement = deterministicBytes(12, 0x5151);
  const replacementSha = cryptoHash(replacement);

  // Retired R4 failure: write fails; before cleanup another file replaces the same-name path;
  // legacy by-name removeEntry deletes the replacement file.
  {
    const dir = createMockDirectory({ writeMode: "throw" });
    let replacementObservedAtCleanup = false;
    const settled = await settlePromise(
      legacyDirectorySave({
        dir,
        targetName: "replace-target.bin",
        bytes: three.original,
        hooks: {
          beforeCleanup({ dir: targetDir, targetName }) {
            targetDir.entries.set(targetName, {
              kind: "file",
              bytes: Uint8Array.from(replacement),
            });
            assert.equal(
              targetDir.entries.get(targetName).bytes.byteLength,
              12,
              "replacement file must be 12 B before legacy cleanup",
            );
            replacementObservedAtCleanup = true;
          },
        },
      }),
    );
    assert.equal(replacementObservedAtCleanup, true);
    assert.equal(settled.ok, false);
    assert.match(settled.error.message, /mock write failure/);
    assert.equal(
      dir.hasEntry("replace-target.bin"),
      false,
      "legacy cleanup removeEntry by name must delete the replacement file",
    );
    assert.equal(dir.counters.removeEntryCalls, 1);
    assert.equal(dir.counters.writeCalls, 1);
    assert.equal(dir.counters.abortCalls, 1);
  }

  // R5 production implementation: replacement file length and SHA-256 stay unchanged across
  // both failure and success saves targeting the same name; removeEntry is never called.
  {
    const dir = createMockDirectory({
      initialEntries: { "replace-target.bin": replacement },
    });
    const disk = createMockDiskFile(three.disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const { env, stats } = createDirectorySaveEnv({
      dir,
      sourceDisk: disk,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });

    let failedDownloadCalls = 0;
    const failedSettled = await settlePromise(
      pickAndSaveReveal({
        source: disk.source,
        sourceHandle: null,
        inspection,
        suggestedName: "replace-target.bin",
        env,
        async revealOneLayer(_source, _inspection, sink) {
          await sink.write(new Uint8Array([0x01, 0x02, 0x03]));
          throw new Error("mock write failure after partial reveal");
        },
        onTriggerDownload() {
          failedDownloadCalls += 1;
        },
      }),
    );
    assert.equal(failedSettled.ok, false);
    assert.equal(failedSettled.error instanceof LegacyV1Error, true);
    assert.equal(failedSettled.error.code, SAVE_ERROR_CODE.WRITE_ERROR);
    assert.equal(failedSettled.error.outcome, "error");
    assert.equal(failedSettled.error.targetState, SAVE_TARGET_STATE.NOT_CREATED);
    assert.equal(failedSettled.error.cleanupVerified, true);
    assert.equal(failedSettled.error.noTargetCreated, true);
    assert.equal(failedDownloadCalls, 0);
    assert.equal(
      dir.counters.removeEntryCalls,
      0,
      "failed cleanup path must never call removeEntry",
    );
    assertDirEntryBytes(
      dir,
      "replace-target.bin",
      replacement,
      replacementSha,
      "save-01-r5-03-after-failure",
    );

    const downloads = [];
    const result = await pickAndSaveReveal({
      source: disk.source,
      sourceHandle: null,
      inspection,
      suggestedName: "replace-target.bin",
      env,
      onTriggerDownload(blob, filename) {
        downloads.push({ blob, filename });
      },
    });
    assert.equal(result.ok, true);
    assert.equal(result.mode, "blob-download-bounded");
    assert.equal(result.bytesWritten, 3);
    assert.equal(result.outputSha256, THREE_JPG_SOURCE_SHA256);
    assert.equal(downloads.length, 1);
    const downloaded = new Uint8Array(await downloads[0].blob.arrayBuffer());
    assert.equal(Buffer.from(downloaded).equals(Buffer.from(three.original)), true);

    assert.equal(stats.showDirectoryPickerCalls, 0, "showDirectoryPicker=0");
    assert.equal(dir.counters.getFileHandleCalls.length, 0, "getFileHandle=0");
    assert.equal(dir.counters.createWritableCalls, 0, "createWritable=0");
    assert.equal(dir.counters.removeEntryCalls, 0, "removeEntry=0");
    assertNoDangerousFsaCalls({ dir, stats }, "save-01-r5-03-r5");
    assert.equal(dir.getEntryCount(), 1);
    assertDirEntryBytes(
      dir,
      "replace-target.bin",
      replacement,
      replacementSha,
      "save-01-r5-03-replacement-preserved",
    );
    disk.assertIntact("save-01-r5-03-source");
  }
});

test("SAVE-01-R5-04: no-sourceHandle <input>/drop inputs never perform unsafe streaming writes; only bounded Blob download or >256 MiB EXCEEDS_BLOB_FALLBACK_LIMIT refusal", async () => {
  const { original, disguised } = loadThreeJpgFixture();
  const four = loadFourMovFixture();
  const existingBytes = deterministicBytes(12, 0x0404);
  const existingSha = cryptoHash(existingBytes);

  const fixtureCases = [
    {
      label: "three",
      original: original,
      disguised: disguised,
      sourceName: "three.bin.jpg",
      sourceLength: 3,
      sourceSha: THREE_JPG_SOURCE_SHA256,
      disguisedLength: 11,
      disguisedSha: THREE_JPG_GOLDEN_SHA256,
    },
    {
      label: "four",
      original: four.original,
      disguised: four.disguised,
      sourceName: "four.bin.mov",
      sourceLength: 4,
      sourceSha: FOUR_MOV_SOURCE_SHA256,
      disguisedLength: 12,
      disguisedSha: FOUR_MOV_GOLDEN_SHA256,
    },
  ];

  for (const sourceCase of [
    { label: "compat-input-null", sourceHandle: null },
    { label: "drag-drop-undefined", sourceHandle: undefined },
  ]) {
    for (const fixture of fixtureCases) {
      const label = `${sourceCase.label}-${fixture.label}`;
      const disk = createMockDiskFile(fixture.disguised, fixture.sourceName, {
        expectedLength: fixture.disguisedLength,
        expectedSha256: fixture.disguisedSha,
      });
      const inspection = await inspectLegacyV1(disk.source);
      assert.equal(inspection.ok, true, label);
      assert.equal(inspection.originalLength, fixture.sourceLength, label);
      const dir = createMockDirectory({
        initialEntries: { "existing-output.bin": existingBytes },
      });
      const { env, stats } = createDirectorySaveEnv({
        dir,
        sourceDisk: disk,
        includeDirectoryPicker: true,
        includeSaveFileTrap: true,
        isSecureContext: true,
      });
      const downloads = [];
      const result = await pickAndSaveReveal({
        source: disk.source,
        sourceHandle: sourceCase.sourceHandle,
        inspection,
        suggestedName: `${fixture.label}-${fixture.sourceLength}b.bin`,
        env,
        onTriggerDownload(blob, filename) {
          downloads.push({ blob, filename });
        },
      });
      assert.equal(result.ok, true, label);
      assert.equal(result.mode, "blob-download-bounded", label);
      assert.equal(result.outcome, "download-initiated", label);
      assert.equal(result.deliveryStatus, SAVE_DELIVERY_STATUS.DOWNLOAD_INITIATED, label);
      assert.equal(result.targetState, SAVE_TARGET_STATE.DOWNLOAD_INITIATED, label);
      assert.equal(result.cleanupVerified, true, label);
      assert.equal(result.creationRequested, false, label);
      assert.equal(result.creationConfirmed, false, label);
      assert.equal(result.writableOpened, false, label);
      assert.equal(result.abortCompleted, false, label);
      assert.equal(result.bytesWritten, fixture.sourceLength, label);
      assert.equal(result.outputSha256, fixture.sourceSha, label);
      assert.equal(result.downgradedFromStreaming, false, label);
      assert.equal(result.streamingDisabledReason, "no-atomic-exclusive-create", label);
      assert.equal(downloads.length, 1, label);
      assert.equal(downloads[0].filename, `${fixture.label}-${fixture.sourceLength}b.bin`, label);
      assert.equal(downloads[0].blob.size, fixture.sourceLength, label);
      const downloaded = new Uint8Array(await downloads[0].blob.arrayBuffer());
      assert.equal(Buffer.from(downloaded).equals(Buffer.from(fixture.original)), true, label);
      assert.equal(cryptoHash(downloaded), fixture.sourceSha, label);
      assert.equal(stats.showDirectoryPickerCalls, 0, `${label}: showDirectoryPicker=0`);
      assert.equal(stats.showSaveFilePickerCalls, 0, `${label}: showSaveFilePicker=0`);
      assert.equal(dir.counters.getFileHandleCalls.length, 0, `${label}: getFileHandle=0`);
      assert.equal(dir.counters.createWritableCalls, 0, `${label}: createWritable=0`);
      assert.equal(dir.counters.removeEntryCalls, 0, `${label}: removeEntry=0`);
      assertNoDangerousFsaCalls({ dir, stats }, `save-01-r5-04-api-${label}`);
      assertDirEntryBytes(
        dir,
        "existing-output.bin",
        existingBytes,
        existingSha,
        `save-01-r5-04-api-${label}`,
      );
      assert.equal(dir.getEntryCount(), 1, label);
      disk.assertIntact(`save-01-r5-04-api-${label}`);
    }

    // >256 MiB output is explicitly refused with EXCEEDS_BLOB_FALLBACK_LIMIT.
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const dir = createMockDirectory();
    const { env, stats } = createDirectorySaveEnv({
      dir,
      sourceDisk: disk,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });
    let revealCalls = 0;
    let downloadCalls = 0;
    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: disk.source,
          sourceHandle: sourceCase.sourceHandle,
          inspection: makeOversizedInspection(inspection),
          suggestedName: "too-large-no-handle.bin",
          env,
          async revealOneLayer() {
            revealCalls += 1;
            return { bytesWritten: 0, outputSha256: "" };
          },
          onTriggerDownload() {
            downloadCalls += 1;
          },
        }),
      (err) =>
        err instanceof LegacyV1Error &&
        err.code === SAVE_ERROR_CODE.EXCEEDS_BLOB_FALLBACK_LIMIT &&
        err.messageKey === "errorCodes.EXCEEDS_BLOB_FALLBACK_LIMIT" &&
        err.reason === "bounded-blob-only" &&
        err.outcome === "error" &&
        err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
        err.cleanupVerified === true &&
        err.cleanedUp === true &&
        err.noTargetCreated === true &&
        err.creationRequested === false &&
        err.writableOpened === false &&
        err.details &&
        err.details.reason === "bounded-blob-only" &&
        err.details.streamingDisabledReason === "no-atomic-exclusive-create" &&
        err.details.originalLength === MAX_BLOB_FALLBACK_BYTES + 1 &&
        err.details.maxBlobFallbackBytes === MAX_BLOB_FALLBACK_BYTES &&
        err.details.downgradedFromStreaming === false &&
        err.details.sourceHandleStatus === "missing",
    );
    assert.equal(revealCalls, 0, `${sourceCase.label}: oversized reveal must not run`);
    assert.equal(downloadCalls, 0, `${sourceCase.label}: oversized download must not run`);
    assertNoDangerousFsaCalls({ dir, stats }, `save-01-r5-04-oversized-${sourceCase.label}`);
    assert.equal(dir.getEntryCount(), 0);
    disk.assertIntact(`save-01-r5-04-oversized-${sourceCase.label}`);
  }

  // UI: <input> and drag/drop with dangerous pickers mounted still use bounded Blob download.
  for (const flow of ["input", "drop"]) {
    const label = `save-01-r5-04-ui-${flow}`;
    const uiDisk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const uiDir = createMockDirectory({
      initialEntries: { "three-restored.bin": existingBytes },
    });
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({
      dir: uiDir,
      sourceDisk: uiDisk,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });
    const ui = await mountRestorerUi({
      lang: "zh-CN",
      showDirectoryPicker: uiEnv.showDirectoryPicker,
      showSaveFilePicker: uiEnv.showSaveFilePicker,
      isSecureContext: true,
    });
    try {
      const file = new File([disguised], "three.bin.jpg", {
        type: "application/octet-stream",
      });
      if (flow === "input") {
        assert.equal(await ui.selectViaInput(file), "ready", label);
      } else {
        ui.get("dropzone").dispatchEvent({
          type: "drop",
          dataTransfer: { files: [file] },
        });
        await waitForUiPhase(ui, "ready", label);
      }
      ui.setOutputName("three-restored.bin");
      assert.equal(await ui.save(), "success", label);
      const zh = ui.readPanels();
      assert.equal(zh.phase, "success", label);
      assert.equal(zh.success.title, "已发起单层下载", label);
      assert.match(zh.success.subtitle, /源文件未被修改/, label);
      assert.equal(zh.success.directoryHidden, true, label);
      assert.match(zh.success.outputName, /three-restored\.bin（最终保存名以浏览器下载管理器为准）/, label);
      assert.match(zh.success.saveMode, /有界浏览器下载（上限 256 MiB）/, label);
      assert.equal(zh.success.outputBytes, "3 字节", label);
      assert.equal(zh.success.shaValue, THREE_JPG_SOURCE_SHA256, label);
      const en = ui.toggleLanguage();
      assert.equal(en.phase, "success", label);
      assert.equal(en.success.title, "Single-layer download initiated", label);
      assert.match(en.success.subtitle, /source file was not modified/i, label);
      assert.equal(en.success.directoryHidden, true, label);
      assert.match(en.success.outputName, /final name controlled by browser/i, label);
      assert.match(en.success.saveMode, /Bounded Browser Download \(max 256 MiB\)/, label);
      assert.equal(en.success.outputBytes, "3 bytes", label);
      assert.equal(en.success.shaValue, THREE_JPG_SOURCE_SHA256, label);
      assert.equal(uiStats.showDirectoryPickerCalls, 0, `${label}: showDirectoryPicker=0`);
      assert.equal(uiStats.showSaveFilePickerCalls, 0, `${label}: showSaveFilePicker=0`);
      assertNoDangerousFsaCalls({ dir: uiDir, stats: uiStats }, label);
      assert.equal(uiDir.getEntryCount(), 1, label);
      assertDirEntryBytes(
        uiDir,
        "three-restored.bin",
        existingBytes,
        existingSha,
        label,
      );
      uiDisk.assertIntact(label);
      await assertBlobFileIntact(file, 11, THREE_JPG_GOLDEN_SHA256, `${label}-file`);
    } finally {
      ui.restore();
    }
  }

  // UI: >256 MiB hashed input shows explicit bounded-download refusal warning, zero API calls.
  {
    const oversizedOriginalLength = MAX_BLOB_FALLBACK_BYTES + 1;
    const virtualFile = createVirtualSource({
      size: oversizedOriginalLength + 8,
      name: "too-large-no-handle.bin.jpg",
      overlays: [
        { offset: 0, bytes: JPG_HEADER_BYTES },
        { offset: oversizedOriginalLength + 4, bytes: trailerBytes(4) },
      ],
    });
    const uiDir = createMockDirectory();
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({
      dir: uiDir,
      includeDirectoryPicker: true,
      includeSaveFileTrap: true,
      isSecureContext: true,
    });
    const ui = await mountRestorerUi({
      lang: "zh-CN",
      showDirectoryPicker: uiEnv.showDirectoryPicker,
      showSaveFilePicker: uiEnv.showSaveFilePicker,
      isSecureContext: true,
    });
    try {
      assert.equal(await ui.selectViaInput(virtualFile), "ready");
      const zh = ui.readPanels();
      assert.equal(zh.phase, "ready");
      assert.equal(zh.blobLimit.hidden, false);
      assert.match(zh.blobLimit.body, /256 MiB/);
      assert.match(zh.blobLimit.body, /已超出上限/);
      assert.match(zh.blobLimit.body, /已拒绝处理/);
      assert.equal(zh.blobLimit.saveButtonDisabled, true);
      assert.match(zh.blobLimit.saveButtonText, /超出 256 MiB 下载上限/);
      const en = ui.toggleLanguage();
      assert.equal(en.phase, "ready");
      assert.equal(en.blobLimit.hidden, false);
      assert.match(en.blobLimit.body, /256 MiB/);
      assert.match(en.blobLimit.body, /exceeds this cap/i);
      assert.match(en.blobLimit.body, /refused/i);
      assert.equal(en.blobLimit.saveButtonDisabled, true);
      assert.match(en.blobLimit.saveButtonText, /Exceeds 256 MiB download cap/);
      assertNoDangerousFsaCalls({ dir: uiDir, stats: uiStats }, "save-01-r5-04-ui-oversized");
      assert.equal(uiDir.getEntryCount(), 0);
    } finally {
      ui.restore();
    }
  }
});

test("SAVE-02-R5-01: unconfirmed creation always classifies as possible_leftover with cleanupVerified=false and non-picker cancelKind in zh-CN/en UI", async () => {
  const { disguised } = loadThreeJpgFixture();

  const unconfirmedCases = [
    {
      label: "ordinary-error",
      params: {
        creationRequested: true,
        creationConfirmed: false,
        error: new Error("creation failed after request"),
      },
      expectedOutcome: "error",
      expectedCancelKind: null,
    },
    {
      label: "abort-error-without-user-cancel",
      params: {
        creationRequested: true,
        creationConfirmed: false,
        error: createAbortError("creation aborted unexpectedly"),
      },
      expectedOutcome: "error",
      expectedCancelKind: null,
    },
    {
      label: "picker-flag-but-creation-requested",
      params: {
        creationRequested: true,
        creationConfirmed: false,
        pickerCancelled: true,
        error: createAbortError("picker path must not claim not_created"),
      },
      expectedOutcome: "error",
      expectedCancelKind: null,
    },
    {
      label: "user-cancel-after-creation-request",
      params: {
        creationRequested: true,
        creationConfirmed: false,
        writableOpened: false,
        userCancelRequested: true,
        error: createAbortError("cancelled after creation request"),
      },
      expectedOutcome: "cancelled",
      expectedCancelKind: "user-cancel",
    },
    {
      label: "stream-removal-claimed-but-creation-unconfirmed",
      params: {
        creationRequested: true,
        creationConfirmed: false,
        writableOpened: true,
        abortCompleted: true,
        removalConfirmed: true,
        error: new Error("unconfirmed creation result"),
      },
      expectedOutcome: "error",
      expectedCancelKind: null,
    },
  ];
  for (const testCase of unconfirmedCases) {
    const result = classifySaveLifecycleOutcome(testCase.params);
    assert.equal(result.targetState, SAVE_TARGET_STATE.POSSIBLE_LEFTOVER, testCase.label);
    assert.equal(result.cleanupVerified, false, testCase.label);
    assert.equal(result.creationRequested, true, testCase.label);
    assert.equal(result.creationConfirmed, false, testCase.label);
    assert.notEqual(result.cancelKind, "picker", testCase.label);
    assert.equal(result.cancelKind, testCase.expectedCancelKind, testCase.label);
    assert.equal(result.outcome, testCase.expectedOutcome, testCase.label);
  }

  // Sanity contrast: picker cancellation without any creation request is still not_created.
  {
    const pickerCancel = classifySaveLifecycleOutcome({
      pickerCancelled: true,
      error: createAbortError("picker cancelled before creation"),
    });
    assert.equal(pickerCancel.outcome, "cancelled");
    assert.equal(pickerCancel.cancelKind, "picker");
    assert.equal(pickerCancel.targetState, SAVE_TARGET_STATE.NOT_CREATED);
    assert.equal(pickerCancel.cleanupVerified, true);
  }

  function makeHostileUnconfirmedFields(targetName) {
    return {
      targetState: SAVE_TARGET_STATE.NOT_CREATED, // hostile input; must be overridden
      cleanupVerified: true, // hostile input; must be overridden
      creationRequested: true,
      creationConfirmed: false,
      writableOpened: false,
      abortCompleted: false,
      removalConfirmed: false,
      abortError: null,
      removeError: null,
      cleanupError: null,
      targetName,
    };
  }

  // UI: thrown ordinary error with creationRequested=true, creationConfirmed=false.
  {
    const targetName = "leftover-ordinary.bin";
    const error = Object.assign(new Error("creation result unknown"), {
      code: "WRITE_ERROR",
      outcome: "error",
      ...makeHostileUnconfirmedFields(targetName),
    });
    const dir = createMockDirectory();
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
    await withPatchedSaveReveal(
      async () => {
        throw error;
      },
      async () => {
        const ui = await mountRestorerUi({
          lang: "zh-CN",
          showDirectoryPicker: uiEnv.showDirectoryPicker,
          showSaveFilePicker: uiEnv.showSaveFilePicker,
          isSecureContext: true,
        });
        try {
          const file = new File([disguised], "three.bin.jpg", {
            type: "application/octet-stream",
          });
          await ui.selectViaInput(file);
          ui.setOutputName(targetName);
          assert.equal(await ui.save(), "error");
          const zh = ui.readPanels();
          assert.equal(zh.phase, "error");
          assert.equal(ui.get("cancelled-panel").hidden, true);
          assert.equal(zh.error.cleanupWarningHidden, false);
          assert.match(zh.error.cleanupWarningTitle, /possible_leftover/);
          assert.match(zh.error.cleanupWarningBody, /可能遗留 0 B 或不完整文件/);
          assert.match(zh.error.cleanupWarningBody, /请手动检查保存位置/);
          assert.match(zh.error.cleanupNote, /请手动检查保存位置中的同名文件「leftover-ordinary\.bin」/);
          const en = ui.toggleLanguage();
          assert.equal(en.phase, "error");
          assert.equal(en.error.cleanupWarningHidden, false);
          assert.match(en.error.cleanupWarningTitle, /possible_leftover/);
          assert.match(en.error.cleanupWarningBody, /0 B or incomplete file may remain/i);
          assert.match(en.error.cleanupWarningBody, /inspect the save location manually/i);
          assert.match(en.error.cleanupNote, /Manually check the save location for "leftover-ordinary\.bin"/);
          assertPossibleLeftoverBilingual(zh, en, "save-02-r5-01-ordinary-error");
          assertNoWritableAbortClaim(zh.visibleText, "save-02-r5-01-ordinary-zh");
          assertNoWritableAbortClaim(en.visibleText, "save-02-r5-01-ordinary-en");
          assertNoDangerousFsaCalls({ dir, stats: uiStats }, "save-02-r5-01-ordinary-error");
          assert.equal(dir.getEntryCount(), 0);
          await assertBlobFileIntact(file, 11, THREE_JPG_GOLDEN_SHA256, "save-02-r5-01-ordinary-file");
        } finally {
          ui.restore();
        }
      },
    );
  }

  // UI: thrown AbortError (no user cancel) must enter error panel with possible_leftover.
  {
    const targetName = "leftover-abort.bin";
    const abortError = Object.assign(
      createAbortError("creation aborted after request"),
      makeHostileUnconfirmedFields(targetName),
    );
    const dir = createMockDirectory();
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
    await withPatchedSaveReveal(
      async () => {
        throw abortError;
      },
      async () => {
        const ui = await mountRestorerUi({
          lang: "zh-CN",
          showDirectoryPicker: uiEnv.showDirectoryPicker,
          showSaveFilePicker: uiEnv.showSaveFilePicker,
          isSecureContext: true,
        });
        try {
          const file = new File([disguised], "three.bin.jpg", {
            type: "application/octet-stream",
          });
          await ui.selectViaInput(file);
          ui.setOutputName(targetName);
          assert.equal(await ui.save(), "error");
          const zh = ui.readPanels();
          assert.equal(zh.phase, "error");
          assert.equal(ui.get("cancelled-panel").hidden, true);
          assert.equal(zh.error.cleanupWarningHidden, false);
          assert.match(zh.error.body, /处理、写入或完成输出文件时发生错误/);
          const en = ui.toggleLanguage();
          assert.equal(en.phase, "error");
          assert.equal(en.error.cleanupWarningHidden, false);
          assert.match(
            en.error.body,
            /An error occurred while preparing, writing, or finalizing the output file/,
          );
          assertPossibleLeftoverBilingual(zh, en, "save-02-r5-01-abort-error");
          assertNoWritableAbortClaim(zh.visibleText, "save-02-r5-01-abort-zh");
          assertNoWritableAbortClaim(en.visibleText, "save-02-r5-01-abort-en");
          assertNoDangerousFsaCalls({ dir, stats: uiStats }, "save-02-r5-01-abort-error");
          assert.equal(dir.getEntryCount(), 0);
          await assertBlobFileIntact(file, 11, THREE_JPG_GOLDEN_SHA256, "save-02-r5-01-abort-file");
        } finally {
          ui.restore();
        }
      },
    );
  }

  // UI: returned cancelled outcome carrying picker flag + creationRequested=true, unconfirmed.
  {
    const outcome = {
      ok: false,
      outcome: "cancelled",
      cancelKind: "picker",
      ...makeHostileUnconfirmedFields("leftover-picker.bin"),
    };
    const dir = createMockDirectory();
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
    await withPatchedSaveReveal(
      async () => outcome,
      async () => {
        const ui = await mountRestorerUi({
          lang: "zh-CN",
          showDirectoryPicker: uiEnv.showDirectoryPicker,
          showSaveFilePicker: uiEnv.showSaveFilePicker,
          isSecureContext: true,
        });
        try {
          const file = new File([disguised], "three.bin.jpg", {
            type: "application/octet-stream",
          });
          await ui.selectViaInput(file);
          ui.setOutputName("leftover-picker.bin");
          assert.equal(await ui.save(), "cancelled");
          const zh = ui.readPanels();
          assert.equal(zh.phase, "cancelled");
          assert.equal(zh.cancelled.cleanupWarningHidden, false);
          assert.match(zh.cancelled.cleanupWarningTitle, /possible_leftover/);
          const en = ui.toggleLanguage();
          assert.equal(en.phase, "cancelled");
          assert.equal(en.cancelled.cleanupWarningHidden, false);
          assert.match(en.cancelled.cleanupWarningTitle, /possible_leftover/);
          assertPossibleLeftoverBilingual(zh, en, "save-02-r5-01-picker-flag");
          assertNoWritableAbortClaim(zh.visibleText, "save-02-r5-01-picker-zh");
          assertNoWritableAbortClaim(en.visibleText, "save-02-r5-01-picker-en");
          assert.equal(
            /你在选择保存位置时取消|Cancelled in the save picker/i.test(
              `${zh.visibleText}\n${en.visibleText}`,
            ),
            false,
          );
          assertNoDangerousFsaCalls({ dir, stats: uiStats }, "save-02-r5-01-picker-flag");
          assert.equal(dir.getEntryCount(), 0);
          await assertBlobFileIntact(file, 11, THREE_JPG_GOLDEN_SHA256, "save-02-r5-01-picker-file");
        } finally {
          ui.restore();
        }
      },
    );
  }

  // UI: thrown AbortError with genuine user cancel but cancelKind='picker' and unconfirmed
  // creation must still render possible_leftover (never picker cancel text).
  {
    const dir = createMockDirectory();
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
    await withPatchedSaveReveal(
      ({ signal }) =>
        new Promise((_resolve, reject) => {
          const fail = () => {
            reject(
              Object.assign(
                createAbortError("picker reported after creation request"),
                { cancelKind: "picker" },
                makeHostileUnconfirmedFields("leftover-user-cancel-picker.bin"),
              ),
            );
          };
          if (!signal || signal.aborted) {
            fail();
            return;
          }
          signal.addEventListener("abort", fail, { once: true });
        }),
      async () => {
        const ui = await mountRestorerUi({
          lang: "zh-CN",
          showDirectoryPicker: uiEnv.showDirectoryPicker,
          showSaveFilePicker: uiEnv.showSaveFilePicker,
          isSecureContext: true,
        });
        try {
          const file = new File([disguised], "three.bin.jpg", {
            type: "application/octet-stream",
          });
          await ui.selectViaInput(file);
          ui.setOutputName("leftover-user-cancel-picker.bin");
          const savePromise = ui.save();
          ui.clickCancel();
          assert.equal(await savePromise, "cancelled");
          const zh = ui.readPanels();
          assert.equal(zh.phase, "cancelled");
          assert.equal(zh.cancelled.cleanupWarningHidden, false);
          assert.match(zh.cancelled.cleanupWarningTitle, /possible_leftover/);
          const en = ui.toggleLanguage();
          assert.equal(en.phase, "cancelled");
          assert.equal(en.cancelled.cleanupWarningHidden, false);
          assert.match(en.cancelled.cleanupWarningTitle, /possible_leftover/);
          assertPossibleLeftoverBilingual(zh, en, "save-02-r5-01-user-cancel-picker");
          assertNoWritableAbortClaim(zh.visibleText, "save-02-r5-01-user-cancel-zh");
          assertNoWritableAbortClaim(en.visibleText, "save-02-r5-01-user-cancel-en");
          assertNoDangerousFsaCalls({ dir, stats: uiStats }, "save-02-r5-01-user-cancel-picker");
          assert.equal(dir.getEntryCount(), 0);
          await assertBlobFileIntact(
            file,
            11,
            THREE_JPG_GOLDEN_SHA256,
            "save-02-r5-01-user-cancel-file",
          );
        } finally {
          ui.restore();
        }
      },
    );
  }
});

test("SAVE-02-R5-02: writableOpened=false forces abortCompleted=false and both zh-CN/en panels never claim the write stream was aborted", async () => {
  const { disguised } = loadThreeJpgFixture();

  // Classifier: writable never opened (cancel after create, even with removalConfirmed=true).
  {
    const cancelled = classifySaveLifecycleOutcome({
      creationRequested: true,
      creationConfirmed: true,
      writableOpened: false,
      abortCompleted: true,
      removalConfirmed: true,
      userCancelRequested: true,
      error: createAbortError("cancelled before opening writable"),
    });
    assert.equal(cancelled.outcome, "cancelled");
    assert.equal(cancelled.cancelKind, "user-cancel");
    assert.equal(cancelled.abortCompleted, false);
    assert.equal(cancelled.targetState, SAVE_TARGET_STATE.CREATED_AND_REMOVED);
    assert.equal(cancelled.cleanupVerified, true);
  }
  {
    const openFailed = classifySaveLifecycleOutcome({
      creationRequested: true,
      creationConfirmed: true,
      writableOpened: false,
      abortCompleted: true,
      removalConfirmed: true,
      error: new Error("createWritable failed"),
    });
    assert.equal(openFailed.outcome, "error");
    assert.equal(openFailed.errorCode, SAVE_ERROR_CODE.WRITE_ERROR);
    assert.equal(openFailed.cancelKind, null);
    assert.equal(openFailed.abortCompleted, false);
    assert.equal(openFailed.targetState, SAVE_TARGET_STATE.CREATED_AND_REMOVED);
    assert.equal(openFailed.cleanupVerified, true);
  }
  {
    const removalUnconfirmed = classifySaveLifecycleOutcome({
      creationRequested: true,
      creationConfirmed: true,
      writableOpened: false,
      abortCompleted: true,
      removalConfirmed: false,
      userCancelRequested: true,
      error: createAbortError("cancelled before opening writable, removal failed"),
    });
    assert.equal(removalUnconfirmed.abortCompleted, false);
    assert.equal(removalUnconfirmed.targetState, SAVE_TARGET_STATE.POSSIBLE_LEFTOVER);
    assert.equal(removalUnconfirmed.cleanupVerified, false);
  }
  // Sanity contrast: an actually opened and aborted stream may report abortCompleted=true.
  {
    const streamAborted = classifySaveLifecycleOutcome({
      creationRequested: true,
      creationConfirmed: true,
      writableOpened: true,
      abortCompleted: true,
      removalConfirmed: true,
      userCancelRequested: true,
      error: createAbortError("cancelled while writing"),
    });
    assert.equal(streamAborted.outcome, "cancelled");
    assert.equal(streamAborted.cancelKind, "aborted");
    assert.equal(streamAborted.abortCompleted, true);
    assert.equal(streamAborted.abortCompleted, true);
    assert.equal(streamAborted.targetState, SAVE_TARGET_STATE.CREATED_AND_REMOVED);
    assert.equal(streamAborted.cleanupVerified, true);
  }

  function makeNoStreamCreatedFields(targetName) {
    return {
      targetState: SAVE_TARGET_STATE.CREATED_AND_REMOVED,
      cleanupVerified: true,
      creationRequested: true,
      creationConfirmed: true,
      writableOpened: false,
      abortCompleted: true, // hostile input; app must force false when stream never opened
      removalConfirmed: true,
      abortError: null,
      removeError: null,
      cleanupError: null,
      targetName,
    };
  }

  // UI cancelled panel: writableOpened=false with removalConfirmed=true.
  {
    const targetName = "no-stream-cancel.bin";
    const outcome = {
      ok: false,
      outcome: "cancelled",
      cancelKind: "user-cancel",
      ...makeNoStreamCreatedFields(targetName),
    };
    const dir = createMockDirectory();
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
    await withPatchedSaveReveal(
      async () => outcome,
      async () => {
        const ui = await mountRestorerUi({
          lang: "zh-CN",
          showDirectoryPicker: uiEnv.showDirectoryPicker,
          showSaveFilePicker: uiEnv.showSaveFilePicker,
          isSecureContext: true,
        });
        try {
          const file = new File([disguised], "three.bin.jpg", {
            type: "application/octet-stream",
          });
          await ui.selectViaInput(file);
          ui.setOutputName(targetName);
          assert.equal(await ui.save(), "cancelled");
          const zh = ui.readPanels();
          assert.equal(zh.phase, "cancelled");
          assert.equal(zh.cancelled.cleanupWarningHidden, true);
          assert.match(zh.cancelled.body, /未打开写入流/);
          assert.match(zh.cancelled.body, /已删除新建目标文件/);
          assertNoWritableAbortClaim(zh.visibleText, "save-02-r5-02-cancel-zh");
          const en = ui.toggleLanguage();
          assert.equal(en.phase, "cancelled");
          assert.equal(en.cancelled.cleanupWarningHidden, true);
          assert.match(en.cancelled.body, /no write stream was opened/i);
          assert.match(en.cancelled.body, /newly created target file was removed/i);
          assertNoWritableAbortClaim(en.visibleText, "save-02-r5-02-cancel-en");
          assertNoDangerousFsaCalls({ dir, stats: uiStats }, "save-02-r5-02-cancel");
          assert.equal(dir.getEntryCount(), 0);
          await assertBlobFileIntact(file, 11, THREE_JPG_GOLDEN_SHA256, "save-02-r5-02-cancel-file");
        } finally {
          ui.restore();
        }
      },
    );
  }

  // UI error panel: returned WRITE_ERROR outcome after creation but before opening stream.
  {
    const targetName = "no-stream-error-return.bin";
    const outcome = {
      ok: false,
      outcome: "error",
      code: "WRITE_ERROR",
      message: "mock createWritable failure",
      ...makeNoStreamCreatedFields(targetName),
    };
    const dir = createMockDirectory();
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
    await withPatchedSaveReveal(
      async () => outcome,
      async () => {
        const ui = await mountRestorerUi({
          lang: "zh-CN",
          showDirectoryPicker: uiEnv.showDirectoryPicker,
          showSaveFilePicker: uiEnv.showSaveFilePicker,
          isSecureContext: true,
        });
        try {
          const file = new File([disguised], "three.bin.jpg", {
            type: "application/octet-stream",
          });
          await ui.selectViaInput(file);
          ui.setOutputName(targetName);
          assert.equal(await ui.save(), "error");
          const zh = ui.readPanels();
          assert.equal(zh.phase, "error");
          assert.equal(zh.error.cleanupWarningHidden, true);
          assert.match(zh.error.cleanupNote, /created_and_removed/);
          assert.match(zh.error.cleanupNote, /未打开写入流/);
          assertNoWritableAbortClaim(zh.visibleText, "save-02-r5-02-error-return-zh");
          const en = ui.toggleLanguage();
          assert.equal(en.phase, "error");
          assert.equal(en.error.cleanupWarningHidden, true);
          assert.match(en.error.cleanupNote, /no write stream was opened/i);
          assert.match(en.error.cleanupNote, /created_and_removed/);
          assertNoWritableAbortClaim(en.visibleText, "save-02-r5-02-error-return-en");
          assertNoDangerousFsaCalls({ dir, stats: uiStats }, "save-02-r5-02-error-return");
          assert.equal(dir.getEntryCount(), 0);
          await assertBlobFileIntact(file, 11, THREE_JPG_GOLDEN_SHA256, "save-02-r5-02-error-return-file");
        } finally {
          ui.restore();
        }
      },
    );
  }

  // UI error panel: thrown ordinary Error and thrown AbortError (no user cancel), never opened stream.
  for (const variant of [
    {
      label: "ordinary-error",
      makeError() {
        return Object.assign(new Error("mock createWritable failure"), {
          outcome: "error",
          code: "WRITE_ERROR",
          ...makeNoStreamCreatedFields("no-stream-error-throw.bin"),
        });
      },
    },
    {
      label: "abort-error-no-user-cancel",
      makeError() {
        return Object.assign(
          createAbortError("createWritable aborted unexpectedly"),
          makeNoStreamCreatedFields("no-stream-error-throw.bin"),
        );
      },
    },
  ]) {
    const dir = createMockDirectory();
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
    await withPatchedSaveReveal(
      async () => {
        throw variant.makeError();
      },
      async () => {
        const ui = await mountRestorerUi({
          lang: "zh-CN",
          showDirectoryPicker: uiEnv.showDirectoryPicker,
          showSaveFilePicker: uiEnv.showSaveFilePicker,
          isSecureContext: true,
        });
        try {
          const file = new File([disguised], "three.bin.jpg", {
            type: "application/octet-stream",
          });
          await ui.selectViaInput(file);
          ui.setOutputName("no-stream-error-throw.bin");
          assert.equal(await ui.save(), "error", variant.label);
          const zh = ui.readPanels();
          assert.equal(zh.phase, "error", variant.label);
          assert.equal(ui.get("cancelled-panel").hidden, true, variant.label);
          assert.equal(zh.error.cleanupWarningHidden, true, variant.label);
          assert.match(zh.error.cleanupNote, /未打开写入流/, variant.label);
          assert.match(zh.error.cleanupNote, /created_and_removed/, variant.label);
          assertNoWritableAbortClaim(zh.visibleText, `save-02-r5-02-throw-zh-${variant.label}`);
          const en = ui.toggleLanguage();
          assert.equal(en.phase, "error", variant.label);
          assert.equal(en.error.cleanupWarningHidden, true, variant.label);
          assert.match(en.error.cleanupNote, /no write stream was opened/i, variant.label);
          assertNoWritableAbortClaim(en.visibleText, `save-02-r5-02-throw-en-${variant.label}`);
          assertNoDangerousFsaCalls({ dir, stats: uiStats }, `save-02-r5-02-throw-${variant.label}`);
          assert.equal(dir.getEntryCount(), 0);
          await assertBlobFileIntact(
            file,
            11,
            THREE_JPG_GOLDEN_SHA256,
            `save-02-r5-02-throw-file-${variant.label}`,
          );
        } finally {
          ui.restore();
        }
      },
    );
  }
});

test("SAVE-02-R5-03: lower-layer read/write/download AbortError without user cancel is WRITE_ERROR -> #error-panel; signal.aborted=true -> #cancelled-panel", async () => {
  const { disguised } = loadThreeJpgFixture();

  // Direct classifier separation.
  {
    const unrequested = createAbortError("unexpected lower-layer abort");
    const r1 = classifySaveLifecycleOutcome({ error: unrequested });
    assert.equal(r1.outcome, "error");
    assert.equal(r1.errorCode, SAVE_ERROR_CODE.WRITE_ERROR);
    assert.equal(r1.cancelKind, null);
    assert.equal(r1.targetState, SAVE_TARGET_STATE.NOT_CREATED);
    assert.equal(r1.cleanupVerified, true);

    const plainNamedAbort = Object.assign(new Error("lower layer named abort"), {
      name: "AbortError",
    });
    const r2 = classifySaveLifecycleOutcome({
      error: plainNamedAbort,
      defaultErrorCode: SAVE_ERROR_CODE.WRITE_ERROR,
    });
    assert.equal(r2.outcome, "error");
    assert.equal(r2.errorCode, SAVE_ERROR_CODE.WRITE_ERROR);
    assert.equal(r2.cancelKind, null);

    const abortErrCode = Object.assign(new Error("ABORT_ERR lower layer"), {
      name: "AbortError",
      code: "ABORT_ERR",
    });
    const r3 = classifySaveLifecycleOutcome({
      error: abortErrCode,
      defaultErrorCode: SAVE_ERROR_CODE.WRITE_ERROR,
    });
    assert.equal(r3.outcome, "error");
    assert.equal(r3.errorCode, SAVE_ERROR_CODE.WRITE_ERROR);
    assert.equal(r3.cancelKind, null);

    const r4 = classifySaveLifecycleOutcome({
      creationRequested: true,
      creationConfirmed: true,
      writableOpened: true,
      removalConfirmed: true,
      error: unrequested,
    });
    assert.equal(r4.outcome, "error");
    assert.equal(r4.cancelKind, null);
    assert.equal(r4.abortCompleted, false);
    assert.equal(r4.targetState, SAVE_TARGET_STATE.POSSIBLE_LEFTOVER);
    assert.equal(r4.cleanupVerified, false);

    const requested = classifySaveLifecycleOutcome({
      error: createAbortError("cancelled by user"),
      userCancelRequested: true,
      creationRequested: false,
      writableOpened: false,
    });
    assert.equal(requested.outcome, "cancelled");
    assert.equal(requested.cancelKind, "user-cancel");
    assert.equal(requested.errorCode, "ABORTED");
    assert.equal(requested.targetState, SAVE_TARGET_STATE.NOT_CREATED);
    assert.equal(requested.cleanupVerified, true);

    const requestedStream = classifySaveLifecycleOutcome({
      error: createAbortError("cancelled while writing"),
      userCancelRequested: true,
      creationRequested: true,
      creationConfirmed: true,
      writableOpened: true,
      abortCompleted: true,
      removalConfirmed: true,
    });
    assert.equal(requestedStream.outcome, "cancelled");
    assert.equal(requestedStream.cancelKind, "aborted");
    assert.equal(requestedStream.abortCompleted, true);
    assert.equal(requestedStream.targetState, SAVE_TARGET_STATE.CREATED_AND_REMOVED);
    assert.equal(requestedStream.cleanupVerified, true);
  }

  // API read AbortError with signal.aborted === false -> WRITE_ERROR error, never cancelled.
  {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const dir = createMockDirectory();
    const { env, stats } = createDirectorySaveEnv({ dir, sourceDisk: disk });
    const failingSource = {
      size: disk.bytes.byteLength,
      name: "three.bin.jpg",
      async readRange() {
        throw createAbortError("lower-layer read aborted unexpectedly");
      },
    };
    let downloadCalls = 0;
    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: failingSource,
          inspection,
          suggestedName: "abort-read.bin",
          env,
          onTriggerDownload() {
            downloadCalls += 1;
          },
        }),
      (err) =>
        err instanceof LegacyV1Error &&
        err.code === SAVE_ERROR_CODE.WRITE_ERROR &&
        err.messageKey === "errorCodes.WRITE_ERROR" &&
        /lower-layer read aborted unexpectedly/.test(err.message) &&
        err.outcome === "error" &&
        err.cancelKind === undefined &&
        err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
        err.cleanupVerified === true &&
        err.cleanedUp === true &&
        err.cleanupError === null &&
        err.abortCompleted === false &&
        err.creationRequested === false &&
        err.writableOpened === false &&
        err.noTargetCreated === true &&
        err.details &&
        err.details.unexpectedAbort === true,
    );
    assert.equal(downloadCalls, 0);
    assertNoDangerousFsaCalls({ dir, stats }, "save-02-r5-03-read-abort");
    assert.equal(dir.getEntryCount(), 0);
    disk.assertIntact("save-02-r5-03-read-abort");
  }

  // API write AbortError with signal.aborted === false -> WRITE_ERROR error, never cancelled.
  {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const dir = createMockDirectory();
    const { env, stats } = createDirectorySaveEnv({ dir, sourceDisk: disk });
    let downloadCalls = 0;
    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: disk.source,
          inspection,
          suggestedName: "abort-write.bin",
          env,
          async revealOneLayer(_source, _inspection, sink) {
            await sink.write(new Uint8Array([0x41]));
            throw createAbortError("lower-layer write aborted unexpectedly");
          },
          onTriggerDownload() {
            downloadCalls += 1;
          },
        }),
      (err) =>
        err instanceof LegacyV1Error &&
        err.code === SAVE_ERROR_CODE.WRITE_ERROR &&
        err.messageKey === "errorCodes.WRITE_ERROR" &&
        /lower-layer write aborted unexpectedly/.test(err.message) &&
        err.outcome === "error" &&
        err.cancelKind === undefined &&
        err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
        err.cleanupVerified === true &&
        err.cleanedUp === true &&
        err.cleanupError === null &&
        err.noTargetCreated === true &&
        err.details &&
        err.details.unexpectedAbort === true,
    );
    assert.equal(downloadCalls, 0);
    assertNoDangerousFsaCalls({ dir, stats }, "save-02-r5-03-write-abort");
    assert.equal(dir.getEntryCount(), 0);
    disk.assertIntact("save-02-r5-03-write-abort");
  }

  // API download AbortError with signal.aborted === false -> outcome error (never cancelled).
  {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const dir = createMockDirectory();
    const { env, stats } = createDirectorySaveEnv({ dir, sourceDisk: disk });
    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: disk.source,
          inspection,
          suggestedName: "abort-download.bin",
          env,
          onTriggerDownload() {
            throw createAbortError("lower-layer download aborted unexpectedly");
          },
        }),
      (err) =>
        err instanceof LegacyV1Error &&
        err.code === SAVE_ERROR_CODE.DOWNLOAD_BLOCKED &&
        err.code !== "ABORTED" &&
        err.outcome === "error" &&
        err.cancelKind === undefined &&
        err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
        err.cleanupVerified === true &&
        err.cleanedUp === true &&
        err.cleanupError === null &&
        err.noTargetCreated === true &&
        err.details &&
        /lower-layer download aborted unexpectedly/.test(err.details.causeMessage || ""),
    );
    assertNoDangerousFsaCalls({ dir, stats }, "save-02-r5-03-download-abort");
    assert.equal(dir.getEntryCount(), 0);
    disk.assertIntact("save-02-r5-03-download-abort");
  }

  // API signal.aborted === true: pre-aborted and abort-during-reveal are cancelled, not error.
  {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const dir = createMockDirectory();
    const { env, stats } = createDirectorySaveEnv({ dir, sourceDisk: disk });
    const preAborted = new AbortController();
    preAborted.abort();
    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: disk.source,
          inspection,
          suggestedName: "pre-aborted-r5-03.bin",
          signal: preAborted.signal,
          env,
        }),
      (err) =>
        isAbortError(err) &&
        err.name === "AbortError" &&
        err.code === "ABORTED" &&
        err.outcome === "cancelled" &&
        err.cancelKind === "user-cancel" &&
        err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
        err.cleanupVerified === true &&
        err.noTargetCreated === true,
    );

    const controller = new AbortController();
    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: disk.source,
          inspection,
          suggestedName: "abort-during-reveal-r5-03.bin",
          signal: controller.signal,
          env,
          onProgress(progress) {
            if (progress.phase === "restore-head") {
              controller.abort();
            }
          },
        }),
      (err) =>
        isAbortError(err) &&
        err.name === "AbortError" &&
        err.code === "ABORTED" &&
        err.outcome === "cancelled" &&
        err.cancelKind === "user-cancel" &&
        err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
        err.cleanupVerified === true &&
        err.cleanedUp === true &&
        err.cleanupError === null &&
        err.noTargetCreated === true,
    );
    assert.equal(controller.signal.aborted, true);
    assertNoDangerousFsaCalls({ dir, stats }, "save-02-r5-03-signal-aborted");
    assert.equal(dir.getEntryCount(), 0);
    disk.assertIntact("save-02-r5-03-signal-aborted");
  }

  // UI real flow: lower-layer read AbortError with no user cancel -> #error-panel WRITE_ERROR.
  {
    const dir = createMockDirectory();
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
    const ui = await mountRestorerUi({
      lang: "zh-CN",
      showDirectoryPicker: uiEnv.showDirectoryPicker,
      showSaveFilePicker: uiEnv.showSaveFilePicker,
      isSecureContext: true,
    });
    try {
      const customFile = createSliceThrowingFile({
        bytes: Uint8Array.from(disguised),
        name: "three.bin.jpg",
        failOnSliceCall: ({ call }) => call >= 3,
      });
      await ui.selectViaInput(customFile);
      ui.setOutputName("abort-read-ui.bin");
      assert.equal(await ui.save(), "error");
      const zh = ui.readPanels();
      assert.equal(zh.phase, "error");
      assert.equal(ui.get("cancelled-panel").hidden, true);
      assert.equal(ui.get("error-panel").hidden, false);
      assert.equal(zh.error.title, "还原过程中发生错误");
      assert.match(zh.error.body, /处理、写入或完成输出文件时发生错误/);
      assert.equal(zh.error.cleanupWarningHidden, true);
      assert.match(zh.error.cleanupNote, /targetState: not_created/);
      assertNoWritableAbortClaim(zh.visibleText, "save-02-r5-03-read-ui-zh");

      const en = ui.toggleLanguage();
      assert.equal(en.phase, "error");
      assert.equal(ui.get("cancelled-panel").hidden, true);
      assert.equal(en.error.title, "Restore failed");
      assert.match(
        en.error.body,
        /An error occurred while preparing, writing, or finalizing the output file/,
      );
      assert.equal(en.error.cleanupWarningHidden, true);
      assert.match(en.error.cleanupNote, /targetState: not_created/);
      assertNoWritableAbortClaim(en.visibleText, "save-02-r5-03-read-ui-en");

      assertNoDangerousFsaCalls({ dir, stats: uiStats }, "save-02-r5-03-read-ui");
      assert.equal(dir.getEntryCount(), 0);
    } finally {
      ui.restore();
    }
  }

  // UI injected lower-layer download AbortError (thrown or returned) with signal.aborted=false
  // maps to WRITE_ERROR -> #error-panel, never #cancelled-panel.
  for (const variant of [
    {
      label: "thrown-raw-abort",
      impl: async () => {
        throw createAbortError("lower-layer download aborted unexpectedly");
      },
    },
    {
      label: "returned-aborted-error",
      impl: async () => ({
        ok: false,
        outcome: "error",
        code: "ABORTED",
        message: "lower-layer download aborted unexpectedly",
        targetName: "abort-download-ui.bin",
        creationRequested: false,
        creationConfirmed: false,
        writableOpened: false,
        abortCompleted: false,
        removalConfirmed: false,
        abortError: null,
        removeError: null,
        cleanupError: null,
        targetState: SAVE_TARGET_STATE.NOT_CREATED,
        cleanupVerified: true,
      }),
    },
  ]) {
    const dir = createMockDirectory();
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
    await withPatchedSaveReveal(
      variant.impl,
      async () => {
        const ui = await mountRestorerUi({
          lang: "zh-CN",
          showDirectoryPicker: uiEnv.showDirectoryPicker,
          showSaveFilePicker: uiEnv.showSaveFilePicker,
          isSecureContext: true,
        });
        try {
          const file = new File([disguised], "three.bin.jpg", {
            type: "application/octet-stream",
          });
          await ui.selectViaInput(file);
          ui.setOutputName("abort-download-ui.bin");
          assert.equal(await ui.save(), "error", variant.label);
          const zh = ui.readPanels();
          assert.equal(zh.phase, "error", variant.label);
          assert.equal(ui.get("cancelled-panel").hidden, true, variant.label);
          assert.equal(zh.error.title, "还原过程中发生错误", variant.label);
          assert.match(zh.error.body, /处理、写入或完成输出文件时发生错误/, variant.label);
          assert.equal(zh.error.cleanupWarningHidden, true, variant.label);
          assert.match(zh.error.cleanupNote, /targetState: not_created/, variant.label);
          assertNoWritableAbortClaim(zh.visibleText, `save-02-r5-03-download-ui-zh-${variant.label}`);
          const en = ui.toggleLanguage();
          assert.equal(en.phase, "error", variant.label);
          assert.equal(ui.get("cancelled-panel").hidden, true, variant.label);
          assert.equal(en.error.title, "Restore failed", variant.label);
          assert.match(
            en.error.body,
            /An error occurred while preparing, writing, or finalizing the output file/,
            variant.label,
          );
          assert.equal(en.error.cleanupWarningHidden, true, variant.label);
          assert.match(en.error.cleanupNote, /targetState: not_created/, variant.label);
          assertNoWritableAbortClaim(en.visibleText, `save-02-r5-03-download-ui-en-${variant.label}`);
          assertNoDangerousFsaCalls({ dir, stats: uiStats }, `save-02-r5-03-download-ui-${variant.label}`);
          assert.equal(dir.getEntryCount(), 0);
          await assertBlobFileIntact(
            file,
            11,
            THREE_JPG_GOLDEN_SHA256,
            `save-02-r5-03-download-ui-file-${variant.label}`,
          );
        } finally {
          ui.restore();
        }
      },
    );
  }

  // UI real flow: signal.aborted === true (user Cancel click) -> #cancelled-panel.
  {
    const dir = createMockDirectory();
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
    const ui = await mountRestorerUi({
      lang: "zh-CN",
      showDirectoryPicker: uiEnv.showDirectoryPicker,
      showSaveFilePicker: uiEnv.showSaveFilePicker,
      isSecureContext: true,
    });
    try {
      const file = new File([disguised], "three.bin.jpg", {
        type: "application/octet-stream",
      });
      await ui.selectViaInput(file);
      ui.setOutputName("signal-aborted-cancel-ui.bin");
      const savePromise = ui.save();
      ui.clickCancel();
      assert.equal(await savePromise, "cancelled");
      const zh = ui.readPanels();
      assert.equal(zh.phase, "cancelled");
      assert.equal(ui.get("error-panel").hidden, true);
      assert.equal(ui.get("cancelled-panel").hidden, false);
      assert.equal(zh.cancelled.cleanupWarningHidden, true);
      assert.match(zh.cancelled.body, /操作已由用户中止，已丢弃内存中的临时分块，未发起下载/);
      assertNoWritableAbortClaim(zh.visibleText, "save-02-r5-03-cancel-ui-zh");
      const en = ui.toggleLanguage();
      assert.equal(en.phase, "cancelled");
      assert.equal(ui.get("error-panel").hidden, true);
      assert.equal(en.cancelled.cleanupWarningHidden, true);
      assert.match(
        en.cancelled.body,
        /Operation cancelled by user and temporary in-memory chunks were discarded before downloading/i,
      );
      assertNoWritableAbortClaim(en.visibleText, "save-02-r5-03-cancel-ui-en");
      assertNoDangerousFsaCalls({ dir, stats: uiStats }, "save-02-r5-03-cancel-ui");
      assert.equal(dir.getEntryCount(), 0);
      await assertBlobFileIntact(file, 11, THREE_JPG_GOLDEN_SHA256, "save-02-r5-03-cancel-ui-file");
    } finally {
      ui.restore();
    }
  }
});

function assertNoUserCancelClaim(text, label) {
  for (const pattern of [
    /操作已由用户取消/,
    /操作已由用户中止/,
    /Operation cancelled/i,
    /\baborted\b/i,
  ]) {
    assert.equal(
      pattern.test(text),
      false,
      `${label}: must not claim user cancellation or lower-layer AbortError (${pattern})`,
    );
  }
}

function assertNoRemovalClaim(text, label) {
  for (const pattern of [/已删除/, /\bremoved\b/i, /created_and_removed/, /清理完成/, /cleaned up/i]) {
    assert.equal(
      pattern.test(text),
      false,
      `${label}: must not claim verified removal (${pattern})`,
    );
  }
}

test("SAVE-02-R6-01: preflight/save AbortError without user cancel renders READ_ERROR/WRITE_ERROR on main-thread and inline Worker paths; getFile() failure clears prior file while picker cancel retains it", async () => {
  const { disguised } = loadThreeJpgFixture();
  const bytes = Uint8Array.from(disguised);
  const readErrorZh = /读取或预检所选文件失败，请确认文件权限及存储状态后重试/;
  const readErrorEn =
    /Failed to read or inspect the selected file\. Check file permissions and storage state and try again/;
  const writeErrorZh = /处理、写入或完成输出文件时发生错误/;
  const writeErrorEn =
    /An error occurred while preparing, writing, or finalizing the output file/;

  // Slice calls 1/2 are trailer/mask inspection; call 3+ is the save/reveal phase.
  for (const pathMode of ["main", "worker"]) {
    for (const failCall of [1, 2, 3]) {
      const label = `save-02-r6-01-${pathMode}-call${failCall}`;
      const dir = createMockDirectory();
      const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
      const nativeBlobSlice = Blob.prototype.slice;
      const savedURL = globalThis.URL;
      const hadWorker = Object.prototype.hasOwnProperty.call(globalThis, "Worker");
      const savedWorker = globalThis.Worker;
      const loops = [];
      let sliceCalls = 0;
      let ui = null;
      try {
        if (pathMode === "worker") {
          const NativeURL = globalThis.URL;
          class LoopbackWorker {
            constructor() {
              this._loop = createLoopbackWorker();
              loops.push(this._loop);
            }
            addEventListener(type, listener) {
              this._loop.fakeWorker.addEventListener(type, listener);
            }
            removeEventListener(type, listener) {
              this._loop.fakeWorker.removeEventListener(type, listener);
            }
            postMessage(message, transfer) {
              return this._loop.fakeWorker.postMessage(message, transfer);
            }
            terminate() {
              this._loop.fakeWorker.terminate();
            }
          }
          class ShimURL extends NativeURL {
            static createObjectURL() {
              return "blob:inline-worker-test";
            }
            static revokeObjectURL() {}
          }
          globalThis.Worker = LoopbackWorker;
          globalThis.URL = ShimURL;
          Blob.prototype.slice = function patchedSlice(...args) {
            sliceCalls += 1;
            if (sliceCalls === failCall) {
              return {
                async arrayBuffer() {
                  throw createAbortError("inline worker read aborted unexpectedly");
                },
              };
            }
            return nativeBlobSlice.apply(this, args);
          };
        }

        ui = await mountRestorerUi({
          lang: "zh-CN",
          showDirectoryPicker: uiEnv.showDirectoryPicker,
          showSaveFilePicker: uiEnv.showSaveFilePicker,
          isSecureContext: true,
          ...(pathMode === "worker" ? { workerSource: "self.onmessage = function () {};" } : {}),
        });
        const targetFile =
          pathMode === "main"
            ? createSliceThrowingFile({
                bytes,
                name: "three.bin.jpg",
                failOnSliceCall: ({ call }) => call === failCall,
              })
            : new File([bytes], "three.bin.jpg", { type: "application/octet-stream" });

        if (failCall <= 2) {
          await ui.selectViaInput(targetFile);
        } else {
          assert.equal(await ui.selectViaInput(targetFile), "ready", label);
          ui.setOutputName("r6-01-target.bin");
          assert.equal(await ui.save(), "error", label);
        }

        const zh = ui.readPanels();
        assert.equal(zh.lang, "zh-CN", label);
        assert.equal(zh.phase, "error", label);
        assert.equal(ui.get("error-panel").hidden, false, label);
        assert.equal(ui.get("cancelled-panel").hidden, true, label);
        assert.equal(ui.get("inspect-panel").hidden, true, label);
        if (pathMode === "worker") {
          assert.match(ui.get("cap-engine-mode").textContent, /Blob Worker/, label);
        }
        if (failCall <= 2) {
          assert.equal(
            zh.error.title,
            "读取或预检所选文件失败（READ_ERROR）",
            label,
          );
          assert.match(zh.error.body, readErrorZh, label);
        } else {
          assert.equal(zh.error.title, "还原过程中发生错误", label);
          assert.match(zh.error.body, writeErrorZh, label);
        }
        assert.equal(zh.error.cleanupWarningHidden, true, label);
        assert.match(zh.error.cleanupNote, /targetState: not_created/, label);
        assertNoUserCancelClaim(zh.visibleText, `${label}-zh`);

        const en = ui.toggleLanguage();
        assert.equal(en.phase, "error", label);
        assert.equal(ui.get("cancelled-panel").hidden, true, label);
        if (failCall <= 2) {
          assert.equal(
            en.error.title,
            "Failed to read or inspect selected file (READ_ERROR)",
            label,
          );
          assert.match(en.error.body, readErrorEn, label);
        } else {
          assert.equal(en.error.title, "Restore failed", label);
          assert.match(en.error.body, writeErrorEn, label);
        }
        assert.equal(en.error.cleanupWarningHidden, true, label);
        assert.match(en.error.cleanupNote, /targetState: not_created/, label);
        assertNoUserCancelClaim(en.visibleText, `${label}-en`);

        if (pathMode === "worker") {
          assert.equal(sliceCalls, failCall, label);
          await assertBlobFileIntact(
            targetFile,
            11,
            THREE_JPG_GOLDEN_SHA256,
            `${label}-source`,
          );
        }
        assertNoDangerousFsaCalls({ dir, stats: uiStats }, label);
        assert.equal(dir.getEntryCount(), 0, label);
      } finally {
        if (ui) ui.restore();
        if (pathMode === "worker") {
          Blob.prototype.slice = nativeBlobSlice;
          globalThis.URL = savedURL;
          if (hadWorker) {
            globalThis.Worker = savedWorker;
          } else {
            delete globalThis.Worker;
          }
          for (const loop of loops) {
            loop.fakeWorker.terminate();
            loop.detach();
          }
        }
      }
    }
  }

  // Picker returned a handle, then handle.getFile() threw AbortError: clear A and show READ_ERROR.
  {
    const dir = createMockDirectory();
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
    const ui = await mountRestorerUi({
      lang: "zh-CN",
      showDirectoryPicker: uiEnv.showDirectoryPicker,
      showSaveFilePicker: uiEnv.showSaveFilePicker,
      isSecureContext: true,
    });
    try {
      const fileA = new File([bytes], "three.bin.jpg", {
        type: "application/octet-stream",
      });
      assert.equal(await ui.selectViaInput(fileA), "ready", "r6-01-get-file-A-ready");
      let pickerCalls = 0;
      ui.window.showOpenFilePicker = async () => {
        pickerCalls += 1;
        return [
          {
            kind: "file",
            name: "replacement.bin.jpg",
            async getFile() {
              throw createAbortError("selected handle retrieval aborted");
            },
          },
        ];
      };
      let anchorClicks = 0;
      ui.setAnchorFactory((anchor) => {
        anchor.click = () => {
          anchorClicks += 1;
          return true;
        };
      });
      ui.get("pick-primary-btn").dispatchEvent({ type: "click" });
      const zh = await waitForUiPhase(ui, "error", "r6-01-get-file");
      assert.equal(pickerCalls, 1, "r6-01-get-file-picker-called");
      assert.equal(ui.get("error-panel").hidden, false);
      assert.equal(ui.get("inspect-panel").hidden, true);
      assert.equal(ui.get("cancelled-panel").hidden, true);
      assert.equal(zh.error.fileNoteHidden, true);
      assert.match(zh.error.title, /获取所选文件失败（READ_ERROR）/);
      assert.match(
        zh.error.body,
        /文件选择器已返回文件句柄，但获取所选文件失败（READ_ERROR）。已清除先前加载的文件状态/,
      );
      assert.match(zh.error.body, /请确认文件权限及存储状态后重新选择文件/);
      assertNoUserCancelClaim(zh.visibleText, "r6-01-get-file-zh");

      const en = ui.toggleLanguage();
      assert.equal(en.phase, "error");
      assert.equal(ui.get("inspect-panel").hidden, true);
      assert.equal(en.error.fileNoteHidden, true);
      assert.match(en.error.title, /Failed to retrieve selected file \(READ_ERROR\)/);
      assert.match(
        en.error.body,
        /The file picker returned a file handle, but retrieving the selected file failed \(READ_ERROR\)\. Any previously loaded file state has been cleared/,
      );
      assertNoUserCancelClaim(en.visibleText, "r6-01-get-file-en");

      // Old file A must not remain saveable after clearing.
      ui.get("save-btn").dispatchEvent({ type: "click" });
      await new Promise((resolve) => setTimeout(resolve, 20));
      assert.equal(anchorClicks, 0, "r6-01-get-file-A-not-downloaded");
      assert.equal(ui.readPanels().phase, "error", "r6-01-get-file-A-not-saved");
      assertNoDangerousFsaCalls({ dir, stats: uiStats }, "r6-01-get-file");
      assert.equal(dir.getEntryCount(), 0);
      await assertBlobFileIntact(fileA, 11, THREE_JPG_GOLDEN_SHA256, "r6-01-get-file-A");
    } finally {
      ui.restore();
    }
  }

  // Contrast: showOpenFilePicker() itself rejecting with AbortError keeps A loaded and saveable.
  {
    const dir = createMockDirectory();
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
    const ui = await mountRestorerUi({
      lang: "zh-CN",
      showDirectoryPicker: uiEnv.showDirectoryPicker,
      showSaveFilePicker: uiEnv.showSaveFilePicker,
      isSecureContext: true,
    });
    try {
      const fileA = new File([bytes], "three.bin.jpg", {
        type: "application/octet-stream",
      });
      assert.equal(await ui.selectViaInput(fileA), "ready", "r6-01-picker-cancel-A-ready");
      let pickerCalls = 0;
      ui.window.showOpenFilePicker = async () => {
        pickerCalls += 1;
        const err = new Error("The user aborted a request.");
        err.name = "AbortError";
        throw err;
      };
      ui.get("pick-primary-btn").dispatchEvent({ type: "click" });
      for (let i = 0; i < 100 && pickerCalls === 0; i += 1) {
        await new Promise((resolve) => setTimeout(resolve, 2));
      }
      assert.equal(pickerCalls, 1, "r6-01-picker-cancel-called");
      await new Promise((resolve) => setTimeout(resolve, 20));
      assert.equal(ui.readPanels().phase, "ready", "r6-01-picker-cancel-A-retained");
      assert.equal(ui.get("inspect-panel").hidden, false);
      assert.equal(ui.get("error-panel").hidden, true);
      const en = ui.toggleLanguage();
      assert.equal(en.phase, "ready");
      assert.equal(ui.get("inspect-panel").hidden, false);
      ui.setOutputName("r6-01-retained.bin");
      assert.equal(await ui.save(), "success", "r6-01-picker-cancel-A-save");
      assertNoDangerousFsaCalls({ dir, stats: uiStats }, "r6-01-picker-cancel");
      assert.equal(dir.getEntryCount(), 0);
      await assertBlobFileIntact(fileA, 11, THREE_JPG_GOLDEN_SHA256, "r6-01-picker-cancel-A");
    } finally {
      ui.restore();
    }
  }

  // Explicit user cancellation still reaches #cancelled-panel.
  {
    const dir = createMockDirectory();
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
    const ui = await mountRestorerUi({
      lang: "zh-CN",
      showDirectoryPicker: uiEnv.showDirectoryPicker,
      showSaveFilePicker: uiEnv.showSaveFilePicker,
      isSecureContext: true,
    });
    try {
      const file = new File([bytes], "three.bin.jpg", {
        type: "application/octet-stream",
      });
      await ui.selectViaInput(file);
      ui.setOutputName("r6-01-cancel.bin");
      const savePromise = ui.save();
      ui.clickCancel();
      assert.equal(await savePromise, "cancelled");
      const zh = ui.readPanels();
      assert.equal(zh.phase, "cancelled");
      assert.equal(ui.get("error-panel").hidden, true);
      assert.equal(ui.get("cancelled-panel").hidden, false);
      assert.match(zh.cancelled.body, /操作已由用户中止/);
      const en = ui.toggleLanguage();
      assert.equal(en.phase, "cancelled");
      assert.match(
        en.cancelled.body,
        /Operation cancelled by user and temporary in-memory chunks were discarded/i,
      );
      assertNoDangerousFsaCalls({ dir, stats: uiStats }, "r6-01-cancel");
      assert.equal(dir.getEntryCount(), 0);
    } finally {
      ui.restore();
    }
  }

  // DOWNLOAD_BLOCKED classification is preserved.
  {
    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const dir = createMockDirectory();
    const { env, stats } = createDirectorySaveEnv({ dir, sourceDisk: disk });
    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: disk.source,
          inspection,
          suggestedName: "r6-01-blocked.bin",
          env,
          onTriggerDownload() {
            return false;
          },
        }),
      (err) =>
        err instanceof LegacyV1Error &&
        err.code === SAVE_ERROR_CODE.DOWNLOAD_BLOCKED &&
        err.messageKey === "errorCodes.DOWNLOAD_BLOCKED" &&
        err.outcome === "error" &&
        err.targetState === SAVE_TARGET_STATE.NOT_CREATED &&
        err.cleanupVerified === true &&
        err.creationRequested === false &&
        err.cancelKind === undefined,
    );
    assertNoDangerousFsaCalls({ dir, stats }, "r6-01-download-blocked");
    assert.equal(dir.getEntryCount(), 0);
    disk.assertIntact("r6-01-download-blocked");
  }
});

test("SAVE-02-R6-02: contradictory lifecycle states stay error/possible_leftover, UI requires removalConfirmed === true, and caps clamp to 256 MiB", async () => {
  // Classifier contradictions never report saved / written_complete.
  for (const [label, params] of [
    [
      "unconfirmed-creation-opened-write-completed",
      {
        creationRequested: true,
        creationConfirmed: false,
        writableOpened: true,
        writeCompleted: true,
      },
    ],
    [
      "unconfirmed-creation-unopened-write-completed",
      {
        creationRequested: true,
        creationConfirmed: false,
        writableOpened: false,
        writeCompleted: true,
      },
    ],
  ]) {
    const result = classifySaveLifecycleOutcome(params);
    assert.equal(result.outcome, "error", label);
    assert.notEqual(result.outcome, "saved", label);
    assert.equal(result.targetState, SAVE_TARGET_STATE.POSSIBLE_LEFTOVER, label);
    assert.notEqual(result.targetState, SAVE_TARGET_STATE.WRITTEN_COMPLETE, label);
    assert.equal(result.cleanupVerified, false, label);
  }
  for (const [label, params] of [
    [
      "confirmed-creation-unopened-write-completed",
      {
        creationRequested: true,
        creationConfirmed: true,
        writableOpened: false,
        writeCompleted: true,
      },
    ],
    [
      "no-creation-write-completed",
      {
        creationRequested: false,
        creationConfirmed: false,
        writableOpened: false,
        writeCompleted: true,
      },
    ],
  ]) {
    const result = classifySaveLifecycleOutcome(params);
    assert.notEqual(result.outcome, "saved", label);
    assert.notEqual(result.targetState, SAVE_TARGET_STATE.WRITTEN_COMPLETE, label);
    assert.equal(result.outcome, "error", label);
  }

  const { disguised } = loadThreeJpgFixture();
  for (const kind of ["error", "cancelled"]) {
    for (const variant of [
      { label: "undefined", include: false, value: undefined },
      { label: "null", include: true, value: null },
      { label: "false", include: true, value: false },
    ]) {
      const label = `save-02-r6-02-${kind}-removal-${variant.label}`;
      const dir = createMockDirectory();
      const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
      const outcome = {
        ok: false,
        targetState: "created_and_removed",
        cleanupVerified: true,
        creationRequested: true,
        creationConfirmed: true,
        writableOpened: true,
        abortCompleted: true,
        abortError: null,
        removeError: null,
        cleanupError: null,
        targetName: "r6-02-hostile.bin",
      };
      if (variant.include) outcome.removalConfirmed = variant.value;
      if (kind === "error") {
        outcome.outcome = "error";
        outcome.code = "WRITE_ERROR";
        outcome.message = "hostile removal confirmation state";
      } else {
        outcome.outcome = "cancelled";
        outcome.cancelKind = "aborted";
      }
      await withPatchedSaveReveal(
        async () => outcome,
        async () => {
          const ui = await mountRestorerUi({
            lang: "zh-CN",
            showDirectoryPicker: uiEnv.showDirectoryPicker,
            showSaveFilePicker: uiEnv.showSaveFilePicker,
            isSecureContext: true,
          });
          try {
            const file = new File([Uint8Array.from(disguised)], "three.bin.jpg", {
              type: "application/octet-stream",
            });
            await ui.selectViaInput(file);
            ui.setOutputName("r6-02-hostile.bin");
            assert.equal(await ui.save(), kind, label);
            const zh = ui.readPanels();
            assert.equal(zh.phase, kind, label);
            if (kind === "error") {
              assert.equal(zh.error.cleanupWarningHidden, false, label);
              assert.match(zh.error.cleanupWarningTitle, /possible_leftover/, label);
              assert.match(zh.error.cleanupWarningBody, /可能遗留 0 B 或不完整文件/, label);
            } else {
              assert.equal(zh.cancelled.cleanupWarningHidden, false, label);
              assert.match(zh.cancelled.cleanupWarningTitle, /possible_leftover/, label);
              assert.match(zh.cancelled.cleanupWarningBody, /可能遗留 0 B 或不完整文件/, label);
            }
            assert.match(zh.visibleText, /请手动检查保存位置/, label);
            assertNoRemovalClaim(zh.visibleText, `${label}-zh`);

            const en = ui.toggleLanguage();
            assert.equal(en.phase, kind, label);
            if (kind === "error") {
              assert.equal(en.error.cleanupWarningHidden, false, label);
              assert.match(en.error.cleanupWarningTitle, /possible_leftover/, label);
              assert.match(en.error.cleanupWarningBody, /0 B or incomplete file may remain/i, label);
            } else {
              assert.equal(en.cancelled.cleanupWarningHidden, false, label);
              assert.match(en.cancelled.cleanupWarningTitle, /possible_leftover/, label);
              assert.match(
                en.cancelled.cleanupWarningBody,
                /0 B or incomplete file may remain/i,
                label,
              );
            }
            assert.match(en.visibleText, /inspect the save location manually/i, label);
            assertNoRemovalClaim(en.visibleText, `${label}-en`);
            assertNoDangerousFsaCalls({ dir, stats: uiStats }, label);
            assert.equal(dir.getEntryCount(), 0, label);
          } finally {
            ui.restore();
          }
        },
      );
    }
  }

  // Positive control: explicit removalConfirmed === true with no cleanup errors renders cleanup notes.
  for (const kind of ["error", "cancelled"]) {
    const label = `save-02-r6-02-${kind}-removal-true`;
    const dir = createMockDirectory();
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
    const outcome = {
      ok: false,
      targetState: "created_and_removed",
      cleanupVerified: true,
      creationRequested: true,
      creationConfirmed: true,
      writableOpened: false,
      abortCompleted: false,
      removalConfirmed: true,
      abortError: null,
      removeError: null,
      cleanupError: null,
      targetName: "r6-02-removed.bin",
    };
    if (kind === "error") {
      outcome.outcome = "error";
      outcome.code = "WRITE_ERROR";
      outcome.message = "post-cleanup failure";
    } else {
      outcome.outcome = "cancelled";
      outcome.cancelKind = "user-cancel";
    }
    await withPatchedSaveReveal(
      async () => outcome,
      async () => {
        const ui = await mountRestorerUi({
          lang: "zh-CN",
          showDirectoryPicker: uiEnv.showDirectoryPicker,
          showSaveFilePicker: uiEnv.showSaveFilePicker,
          isSecureContext: true,
        });
        try {
          const file = new File([Uint8Array.from(disguised)], "three.bin.jpg", {
            type: "application/octet-stream",
          });
          await ui.selectViaInput(file);
          ui.setOutputName("r6-02-removed.bin");
          assert.equal(await ui.save(), kind, label);
          const zh = ui.readPanels();
          assert.equal(zh.phase, kind, label);
          if (kind === "error") {
            assert.equal(zh.error.cleanupWarningHidden, true, label);
            assert.match(zh.error.cleanupNote, /未打开写入流，已删除新建目标文件/, label);
          } else {
            assert.equal(zh.cancelled.cleanupWarningHidden, true, label);
            assert.match(zh.cancelled.body, /未打开写入流，已删除新建目标文件/, label);
          }
          assert.equal(/possible_leftover/.test(zh.visibleText), false, label);
          const en = ui.toggleLanguage();
          assert.equal(en.phase, kind, label);
          if (kind === "error") {
            assert.equal(en.error.cleanupWarningHidden, true, label);
            assert.match(
              en.error.cleanupNote,
              /no write stream was opened, and the newly created target file was removed/i,
              label,
            );
          } else {
            assert.equal(en.cancelled.cleanupWarningHidden, true, label);
            assert.match(
              en.cancelled.body,
              /no write stream was opened, and the newly created target file was removed/i,
              label,
            );
          }
          assert.equal(/possible_leftover/.test(en.visibleText), false, label);
          assertNoDangerousFsaCalls({ dir, stats: uiStats }, label);
          assert.equal(dir.getEntryCount(), 0, label);
        } finally {
          ui.restore();
        }
      },
    );
  }

  // §3.3: caller-supplied cap above 256 MiB is clamped down to 256 MiB.
  {
    const oversizedLimit = 512 * 1024 * 1024;
    const resolvedAtCap = resolveEffectiveSaveMode({
      maxBlobFallbackBytes: oversizedLimit,
      originalLength: MAX_BLOB_FALLBACK_BYTES,
    });
    assert.equal(resolvedAtCap.maxBlobFallbackBytes, MAX_BLOB_FALLBACK_BYTES);
    assert.equal(resolvedAtCap.maxBlobFallbackBytes, 268435456);
    assert.equal(resolvedAtCap.exceedsBlobFallbackLimit, false);
    assert.equal(resolvedAtCap.canSave, true);

    const resolvedOver = resolveEffectiveSaveMode({
      maxBlobFallbackBytes: oversizedLimit,
      originalLength: MAX_BLOB_FALLBACK_BYTES + 1,
    });
    assert.equal(resolvedOver.maxBlobFallbackBytes, MAX_BLOB_FALLBACK_BYTES);
    assert.equal(resolvedOver.exceedsBlobFallbackLimit, true);
    assert.equal(resolvedOver.canSave, false);

    const resolvedCapabilities = resolveEffectiveSaveMode({
      capabilities: { maxBlobFallbackBytes: oversizedLimit },
      originalLength: MAX_BLOB_FALLBACK_BYTES + 1,
    });
    assert.equal(resolvedCapabilities.maxBlobFallbackBytes, MAX_BLOB_FALLBACK_BYTES);
    assert.equal(resolvedCapabilities.canSave, false);

    const disk = createMockDiskFile(disguised, "three.bin.jpg", {
      expectedLength: 11,
      expectedSha256: THREE_JPG_GOLDEN_SHA256,
    });
    const inspection = await inspectThreeJpg(disk);
    const dir = createMockDirectory();
    const { env, stats } = createDirectorySaveEnv({ dir, sourceDisk: disk });
    let revealCalls = 0;
    let downloadCalls = 0;
    await assert.rejects(
      () =>
        pickAndSaveReveal({
          source: disk.source,
          inspection: makeOversizedInspection(inspection),
          suggestedName: "r6-02-over-cap.bin",
          maxBlobFallbackBytes: oversizedLimit,
          env,
          async revealOneLayer() {
            revealCalls += 1;
            return { bytesWritten: 0, outputSha256: "" };
          },
          onTriggerDownload() {
            downloadCalls += 1;
          },
        }),
      (err) =>
        err instanceof LegacyV1Error &&
        err.code === SAVE_ERROR_CODE.EXCEEDS_BLOB_FALLBACK_LIMIT &&
        err.messageKey === "errorCodes.EXCEEDS_BLOB_FALLBACK_LIMIT" &&
        err.details &&
        err.details.maxBlobFallbackBytes === MAX_BLOB_FALLBACK_BYTES &&
        err.details.maxBlobFallbackBytes === 268435456 &&
        err.details.originalLength === MAX_BLOB_FALLBACK_BYTES + 1,
    );
    assert.equal(revealCalls, 0);
    assert.equal(downloadCalls, 0);
    assertNoDangerousFsaCalls({ dir, stats }, "save-02-r6-02-clamp");
    assert.equal(dir.getEntryCount(), 0);
    disk.assertIntact("save-02-r6-02-clamp");
  }
});

function summarizeWorkerMessage(message, transfer) {
  const summary = {
    type: message && message.type,
    id: message && message.id,
  };
  if (message && Object.prototype.hasOwnProperty.call(message, "seq")) {
    summary.seq = message.seq;
  }
  if (message && message.type === "chunk") {
    summary.chunkLength =
      message.chunk && typeof message.chunk.byteLength === "number"
        ? message.chunk.byteLength
        : null;
    summary.transferCount = Array.isArray(transfer) ? transfer.length : 0;
    summary.transferAllArrayBuffers =
      Array.isArray(transfer) &&
      transfer.length > 0 &&
      transfer.every((item) => item instanceof ArrayBuffer);
  }
  if (message && message.type === "chunk-ack") {
    summary.ok = message.ok;
  }
  return summary;
}

function cloneWithOptionalTransfer(message, transfer) {
  if (Array.isArray(transfer) && transfer.length > 0) {
    return structuredClone(message, { transfer: Array.from(transfer) });
  }
  return structuredClone(message);
}

function createLoopbackWorker() {
  const mainListeners = new Set();
  const workerListeners = new Set();
  const stats = { mainToWorker: [], workerToMain: [] };
  let terminated = false;

  const fakeWorker = {
    addEventListener(type, listener) {
      if (type === "message") {
        mainListeners.add(listener);
      }
    },
    removeEventListener(type, listener) {
      if (type === "message") {
        mainListeners.delete(listener);
      }
    },
    postMessage(message, transfer) {
      stats.mainToWorker.push(summarizeWorkerMessage(message, transfer));
      const cloned = cloneWithOptionalTransfer(message, transfer);
      queueMicrotask(() => {
        if (terminated) {
          return;
        }
        for (const listener of Array.from(workerListeners)) {
          listener({ data: cloned });
        }
      });
    },
    terminate() {
      terminated = true;
    },
  };

  const scope = {
    addEventListener(type, listener) {
      if (type === "message") {
        workerListeners.add(listener);
      }
    },
    removeEventListener(type, listener) {
      if (type === "message") {
        workerListeners.delete(listener);
      }
    },
    postMessage(message, transfer) {
      stats.workerToMain.push(summarizeWorkerMessage(message, transfer));
      const cloned = cloneWithOptionalTransfer(message, transfer);
      queueMicrotask(() => {
        if (terminated) {
          return;
        }
        for (const listener of Array.from(mainListeners)) {
          listener({ data: cloned });
        }
      });
    },
  };

  const detach = attachV1Worker(scope);
  return {
    fakeWorker,
    scope,
    stats,
    detach,
    isTerminated: () => terminated,
  };
}

async function waitFor(predicate, label, timeoutMs = 2000) {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) {
      throw new Error(`Timed out waiting for ${label}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 2));
  }
}

test("v1Worker streams chunks with chunk-ack backpressure and Transferable buffers", async () => {
  const original = deterministicBytes(300, 0x7777);
  const disguised = buildDisguisedBytes(original, JPG_HEADER_BYTES);
  const file = new Blob([disguised], { type: "application/octet-stream" });

  const loop = createLoopbackWorker();
  const runner = createV1WorkerRunner({
    createWorker: () => loop.fakeWorker,
    probeTimeoutMs: 500,
  });

  try {
    const engine = await runner.ready();
    assert.equal(engine.mode, "worker");
    assert.equal(runner.mode, "worker");
    assert.ok(loop.stats.mainToWorker.some((msg) => msg.type === "ping"));
    assert.ok(loop.stats.workerToMain.some((msg) => msg.type === "pong"));

    const inspection = await runner.inspect(file, {
      name: "worker-backpressure.bin.jpg",
    });
    assert.equal(inspection.ok, true);
    assert.equal(inspection.confidence, "KNOWN_MASK");
    assert.equal(inspection.recognizedMask, "JPG");
    assert.equal(inspection.originalLength, original.length);

    const received = [];
    let releaseCurrent = null;
    let activeWrites = 0;
    let maxActiveWrites = 0;
    const progressEvents = [];

    const sink = {
      write(chunk) {
        activeWrites += 1;
        maxActiveWrites = Math.max(maxActiveWrites, activeWrites);
        received.push(new Uint8Array(chunk));
        return new Promise((resolve) => {
          releaseCurrent = () => {
            releaseCurrent = null;
            activeWrites -= 1;
            resolve();
          };
        });
      },
    };

    const expectedChunkLengths = [4, 64, 64, 64, 64, 40];
    const revealPromise = runner.revealOneLayer(
      file,
      inspection,
      sink,
      {
        name: "worker-backpressure.bin.jpg",
        blockSize: 64,
        onProgress(progress) {
          progressEvents.push(progress);
        },
      },
    );

    await waitFor(
      () => received.length === 1 && typeof releaseCurrent === "function",
      "first worker chunk",
    );
    await new Promise((resolve) => setTimeout(resolve, 25));

    assert.equal(received.length, 1, "no next chunk before chunk-ack");
    assert.equal(activeWrites, 1);
    assert.equal(maxActiveWrites, 1);
    assert.equal(
      loop.stats.workerToMain.filter((msg) => msg.type === "chunk").length,
      1,
    );
    assert.equal(
      loop.stats.mainToWorker.filter((msg) => msg.type === "chunk-ack").length,
      0,
      "main must not acknowledge before sink.write resolves",
    );

    for (let i = 0; i < expectedChunkLengths.length; i += 1) {
      await waitFor(
        () => received.length === i + 1 && typeof releaseCurrent === "function",
        `worker chunk ${i + 1}`,
      );
      assert.equal(
        received[i].length,
        expectedChunkLengths[i],
        `chunk ${i} length`,
      );
      assert.equal(maxActiveWrites, 1);
      assert.equal(activeWrites, 1);
      assert.equal(
        loop.stats.workerToMain.filter((msg) => msg.type === "chunk").length,
        i + 1,
      );
      assert.equal(
        loop.stats.mainToWorker.filter((msg) => msg.type === "chunk-ack")
          .length,
        i,
      );
      const release = releaseCurrent;
      release();
    }

    const result = await revealPromise;
    assert.equal(result.bytesWritten, original.length);
    assert.equal(received.length, expectedChunkLengths.length);
    const restored = Buffer.concat(received);
    assert.equal(restored.length, original.length);
    assert.equal(restored.equals(Buffer.from(original)), true);
    assert.equal(result.outputSha256, cryptoHash(restored));

    const chunkMessages = loop.stats.workerToMain.filter(
      (msg) => msg.type === "chunk",
    );
    assert.equal(chunkMessages.length, expectedChunkLengths.length);
    for (const chunkMessage of chunkMessages) {
      assert.equal(chunkMessage.transferCount, 1);
      assert.equal(chunkMessage.transferAllArrayBuffers, true);
    }

    const ackMessages = loop.stats.mainToWorker.filter(
      (msg) => msg.type === "chunk-ack",
    );
    assert.deepEqual(
      ackMessages.map((msg) => msg.seq),
      [0, 1, 2, 3, 4, 5],
    );
    assert.ok(ackMessages.every((msg) => msg.ok === true));

    const progressBytes = progressEvents.map((event) => event.bytesWritten);
    assert.ok(progressBytes.includes(4));
    assert.equal(progressBytes[progressBytes.length - 1], original.length);
  } finally {
    runner.terminate();
    loop.detach();
  }
});

test("v1Worker cancellation posts cancel and rejects with AbortError after the first chunk", async () => {
  const original = deterministicBytes(300, 0x8888);
  const disguised = buildDisguisedBytes(original, JPG_HEADER_BYTES);
  const file = new Blob([disguised], { type: "application/octet-stream" });

  const loop = createLoopbackWorker();
  const runner = createV1WorkerRunner({
    createWorker: () => loop.fakeWorker,
    probeTimeoutMs: 500,
  });

  try {
    const engine = await runner.ready();
    assert.equal(engine.mode, "worker");

    const inspection = await runner.inspect(file, {
      name: "worker-cancel.bin.jpg",
    });
    assert.equal(inspection.ok, true);

    const controller = new AbortController();
    let writeCalls = 0;
    const sink = {
      async write() {
        writeCalls += 1;
        if (writeCalls === 1) {
          controller.abort();
        }
      },
    };

    await assert.rejects(
      () =>
        runner.revealOneLayer(file, inspection, sink, {
          name: "worker-cancel.bin.jpg",
          blockSize: 64,
          signal: controller.signal,
        }),
      (err) =>
        isAbortError(err) &&
        err.name === "AbortError" &&
        err.code === "ABORTED",
    );

    await new Promise((resolve) => setTimeout(resolve, 25));

    assert.equal(controller.signal.aborted, true);
    assert.equal(writeCalls, 1);
    assert.ok(
      loop.stats.mainToWorker.some((msg) => msg.type === "cancel"),
      "runner must notify worker of cancellation",
    );
    assert.equal(
      loop.stats.workerToMain.filter((msg) => msg.type === "chunk").length,
      1,
    );
    assert.ok(
      loop.stats.workerToMain.some((msg) => msg.type === "aborted"),
      "worker must report aborted after cancellation",
    );
  } finally {
    runner.terminate();
    loop.detach();
  }
});

test("v1Worker falls back losslessly to main-thread when file:// Worker throws SecurityError", async () => {
  const original = deterministicBytes(300, 0x9999);
  const disguised = buildDisguisedBytes(original, JPG_HEADER_BYTES);
  const file = new Blob([disguised], { type: "application/octet-stream" });

  let workerConstructed = 0;
  const createdUrls = [];
  const revokedUrls = [];

  class BlockedFileWorker {
    constructor(url) {
      workerConstructed += 1;
      const error = new Error(`Blocked Worker under file:// (${url})`);
      error.name = "SecurityError";
      throw error;
    }
  }

  const env = {
    Worker: BlockedFileWorker,
    Blob,
    URL: {
      createObjectURL(blob) {
        const url = `blob:mock/${createdUrls.length}`;
        createdUrls.push({ url, blob });
        return url;
      },
      revokeObjectURL(url) {
        revokedUrls.push(url);
      },
    },
  };

  const runner = createV1WorkerRunner({
    workerSource: "self.onmessage = function () {};",
    probeTimeoutMs: 100,
    env,
  });

  try {
    const engine = await runner.ready();
    assert.deepEqual(engine, { mode: "main", reason: "blocked" });
    assert.equal(runner.mode, "main-thread");
    assert.equal(workerConstructed, 1);
    assert.equal(createdUrls.length, 1);
    assert.equal(createdUrls[0].blob instanceof Blob, true);
    assert.equal(revokedUrls.includes(createdUrls[0].url), true);

    const inspection = await runner.inspect(file, {
      name: "worker-fallback.bin.jpg",
    });
    assert.equal(inspection.ok, true);
    assert.equal(inspection.confidence, "KNOWN_MASK");
    assert.equal(inspection.recognizedMask, "JPG");
    assert.equal(inspection.originalLength, original.length);

    const chunks = [];
    const progressEvents = [];
    const result = await runner.revealOneLayer(
      file,
      inspection,
      {
        write(chunk) {
          chunks.push(new Uint8Array(chunk));
        },
      },
      {
        name: "worker-fallback.bin.jpg",
        blockSize: 64,
        onProgress(progress) {
          progressEvents.push(progress);
        },
      },
    );

    assert.equal(result.bytesWritten, original.length);
    const restored = Buffer.concat(chunks);
    assert.equal(restored.length, original.length);
    assert.equal(restored.equals(Buffer.from(original)), true);
    assert.equal(result.outputSha256, cryptoHash(restored));
    assert.equal(runner.engine.mode, "main");
    assert.equal(runner.engine.reason, "blocked");
    assert.ok(progressEvents.length > 0);
  } finally {
    runner.terminate();
  }
});

function collectJsFiles(dir) {
  const files = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...collectJsFiles(fullPath));
    } else if (entry.isFile() && entry.name.endsWith(".js")) {
      files.push(fullPath);
    }
  }
  return files;
}

test("compliance: web-restorer/src has zero canvas, fetch/XHR/WebSocket, HTTP(S) URLs, or dangerous filesystem APIs", () => {
  const jsFiles = collectJsFiles(SOURCE_DIR);
  assert.ok(jsFiles.length >= 10, `expected to scan all src .js files, found ${jsFiles.length}`);
  assert.ok(
    jsFiles.some((file) => path.relative(SOURCE_DIR, file) === "core/v1.js"),
    "scanner must reach nested core files",
  );

  const forbiddenPatterns = [
    ["HTMLCanvasElement", /\bHTMLCanvasElement\b/],
    [
      "getContext('2d'|'webgl')",
      /\bgetContext\s*\(\s*["'](?:2d|webgl2?|experimental-webgl)["']/i,
    ],
    ["fetch(", /\bfetch\s*\(/],
    ["XMLHttpRequest", /\bXMLHttpRequest\b/],
    ["WebSocket", /\bWebSocket\b/],
    ["sendBeacon", /\bsendBeacon\b/],
    ["http://", /http:\/\//i],
    ["https://", /https:\/\//i],
    ...DANGEROUS_FSA_APIS.map((api) => [
      `dangerous filesystem API ${api}`,
      new RegExp(`\\b${api}\\b`),
    ]),
  ];

  for (const filePath of jsFiles) {
    const text = fs.readFileSync(filePath, "utf8");
    for (const [label, pattern] of forbiddenPatterns) {
      assert.equal(
        pattern.test(text),
        false,
        `${path.relative(SOURCE_DIR, filePath)} matched forbidden ${label}`,
      );
    }
  }
});

const R7_SOURCE_LANGS = Object.freeze(["zh-CN", "en"]);

const R7_GET_FILE_ERROR_COPY = Object.freeze({
  "zh-CN": {
    title: /获取所选文件失败（READ_ERROR）/,
    body: /文件选择器已返回文件句柄，但获取所选文件失败（READ_ERROR）/,
  },
  en: {
    title: /Failed to retrieve selected file \(READ_ERROR\)/,
    body: /The file picker returned a file handle, but retrieving the selected file failed \(READ_ERROR\)/,
  },
});

function createRejectableDeferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function withInlineWorkerGlobals(fn) {
  const NativeURL = globalThis.URL;
  const hadWorker = Object.prototype.hasOwnProperty.call(globalThis, "Worker");
  const savedWorker = globalThis.Worker;
  const loops = [];

  class LoopbackWorker {
    constructor() {
      this._loop = createLoopbackWorker();
      loops.push(this._loop);
    }
    addEventListener(type, listener) {
      this._loop.fakeWorker.addEventListener(type, listener);
    }
    removeEventListener(type, listener) {
      this._loop.fakeWorker.removeEventListener(type, listener);
    }
    postMessage(message, transfer) {
      return this._loop.fakeWorker.postMessage(message, transfer);
    }
    terminate() {
      this._loop.fakeWorker.terminate();
    }
  }

  class ShimURL extends NativeURL {
    static createObjectURL() {
      return "blob:inline-worker-r7-test";
    }
    static revokeObjectURL() {}
  }

  globalThis.Worker = LoopbackWorker;
  globalThis.URL = ShimURL;
  try {
    return await fn(loops);
  } finally {
    globalThis.URL = NativeURL;
    if (hadWorker) {
      globalThis.Worker = savedWorker;
    } else {
      delete globalThis.Worker;
    }
    for (const loop of loops) {
      loop.fakeWorker.terminate();
      loop.detach();
    }
  }
}

async function withR7MountedUi({ lang, uiEnv, pathMode = "main" }, fn) {
  const run = async () => {
    const ui = await mountRestorerUi({
      lang,
      showDirectoryPicker: uiEnv.showDirectoryPicker,
      showSaveFilePicker: uiEnv.showSaveFilePicker,
      isSecureContext: true,
      ...(pathMode === "worker" ? { workerSource: "self.onmessage = function () {};" } : {}),
    });
    try {
      return await fn(ui);
    } finally {
      ui.restore();
    }
  };
  if (pathMode === "worker") {
    return withInlineWorkerGlobals(run);
  }
  return run();
}

function assertR7GetFileReadErrorPanel(ui, lang, label) {
  const panels = ui.readPanels();
  assert.equal(panels.lang, lang, `${label}: language`);
  assert.equal(panels.phase, "error", `${label}: must enter error state`);
  assert.equal(ui.get("error-panel").hidden, false, `${label}: error panel visible`);
  assert.equal(ui.get("inspect-panel").hidden, true, `${label}: inspect panel hidden`);
  assert.equal(ui.get("cancelled-panel").hidden, true, `${label}: cancelled panel hidden`);
  assert.match(panels.error.title, R7_GET_FILE_ERROR_COPY[lang].title, `${label}: READ_ERROR title`);
  assert.match(panels.error.body, R7_GET_FILE_ERROR_COPY[lang].body, `${label}: READ_ERROR body`);
  assert.equal(panels.error.cleanupWarningHidden, true, `${label}: no leftover warning for read failure`);
  assert.match(panels.error.cleanupNote, /targetState: not_created/, `${label}: not_created note`);
  assertNoUserCancelClaim(panels.visibleText, `${label}-${lang}`);
  return panels;
}

test("SAVE-02-R7-01: pending getFile() blocks stale save, late results cannot overwrite newer selection, and drop failure without fallback clears prior file (zh-CN & en)", async () => {
  const three = loadThreeJpgFixture();
  const four = loadFourMovFixture();
  const threeBytes = Uint8Array.from(three.disguised);
  const fourBytes = Uint8Array.from(four.disguised);

  // Counterexample A: picker returned a valid new handle B whose getFile() stays pending.
  // Stale file A must immediately leave the saveable state; B's AbortError must surface
  // READ_ERROR without any user-cancel copy and without ever downloading A.
  for (const lang of R7_SOURCE_LANGS) {
    for (const pathMode of ["main", "worker"]) {
      const label = `save-02-r7-01-A-${lang}-${pathMode}`;
      const dir = createMockDirectory();
      const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
      await withR7MountedUi({ lang, uiEnv, pathMode }, async (ui) => {
        const fileA = new File([threeBytes], "three.bin.jpg", {
          type: "application/octet-stream",
        });
        assert.equal(await ui.selectViaInput(fileA), "ready", `${label}: A ready`);
        assert.equal(ui.get("inspect-panel").hidden, false, `${label}: A inspect visible`);
        if (pathMode === "worker") {
          await waitFor(
            () => /Blob Worker/.test(ui.get("cap-engine-mode").textContent),
            `${label}: inline worker engine active`,
          );
        }

        let anchorClicks = 0;
        ui.setAnchorFactory((anchor) => {
          anchor.click = () => {
            anchorClicks += 1;
            return true;
          };
        });

        const deferredB = createRejectableDeferred();
        let pickerCalls = 0;
        ui.window.showOpenFilePicker = async () => {
          pickerCalls += 1;
          return [
            {
              kind: "file",
              name: "replacement.bin.jpg",
              getFile() {
                return deferredB.promise;
              },
            },
          ];
        };

        ui.get("pick-primary-btn").dispatchEvent({ type: "click" });
        await waitFor(
          () => pickerCalls === 1 && !ui.get("inspecting-panel").hidden,
          `${label}: B getFile pending state`,
        );
        assert.equal(ui.get("inspect-panel").hidden, true, `${label}: inspect panel hidden immediately`);
        assert.equal(ui.get("save-btn").disabled, true, `${label}: save button disabled immediately`);
        assert.equal(ui.get("save-btn").disabled, true, `${label}: stale A cannot be saved`);

        ui.get("save-btn").dispatchEvent({ type: "click" });
        await new Promise((resolve) => setTimeout(resolve, 20));
        assert.equal(anchorClicks, 0, `${label}: stale A must not download while B is pending`);
        assert.notEqual(ui.readPanels().phase, "success", `${label}: no success while B pending`);
        assert.notEqual(ui.readPanels().phase, "error", `${label}: still pending, not error`);

        deferredB.reject(createAbortError("selected handle retrieval aborted"));
        await waitForUiPhase(ui, "error", `${label}: B getFile AbortError`);
        assertR7GetFileReadErrorPanel(ui, lang, label);
        assert.equal(ui.get("error-file-note").hidden, true, `${label}: stale A file note cleared`);

        ui.get("save-btn").dispatchEvent({ type: "click" });
        await new Promise((resolve) => setTimeout(resolve, 20));
        assert.equal(anchorClicks, 0, `${label}: A must never be downloaded after B failure`);
        assert.equal(ui.readPanels().phase, "error", `${label}: stays in READ_ERROR`);
        assertNoDangerousFsaCalls({ dir, stats: uiStats }, label);
        assert.equal(dir.getEntryCount(), 0, label);
        await assertBlobFileIntact(fileA, 11, THREE_JPG_GOLDEN_SHA256, `${label}-source-A`);
      });
    }
  }

  // Counterexample B: while B's getFile() is pending, a newer C is loaded through the
  // compatible <input type="file"> path. A late B rejection or resolution must never
  // clear, replace, or error out the newer ready selection C.
  for (const lang of R7_SOURCE_LANGS) {
    for (const lateSettlement of ["reject", "resolve"]) {
      const label = `save-02-r7-01-B-${lang}-${lateSettlement}`;
      const dir = createMockDirectory();
      const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
      await withR7MountedUi({ lang, uiEnv }, async (ui) => {
        const fileA = new File([threeBytes], "three.bin.jpg", {
          type: "application/octet-stream",
        });
        assert.equal(await ui.selectViaInput(fileA), "ready", `${label}: A ready`);

        const fileB = new File([threeBytes], "replacement.bin.jpg", {
          type: "application/octet-stream",
        });
        const deferredB = createRejectableDeferred();
        let pickerCalls = 0;
        ui.window.showOpenFilePicker = async () => {
          pickerCalls += 1;
          return [
            {
              kind: "file",
              name: "replacement.bin.jpg",
              getFile() {
                return deferredB.promise;
              },
            },
          ];
        };

        ui.get("pick-primary-btn").dispatchEvent({ type: "click" });
        await waitFor(
          () => pickerCalls === 1 && !ui.get("inspecting-panel").hidden,
          `${label}: B getFile pending`,
        );
        assert.equal(ui.get("inspect-panel").hidden, true, `${label}: A cleared while B pending`);

        const fileC = new File([fourBytes], "four.bin.mov", {
          type: "application/octet-stream",
        });
        const phaseC = await ui.selectViaInput(fileC);
        assert.equal(phaseC, "ready", `${label}: C ready while B still pending`);
        assert.equal(ui.get("inspect-panel").hidden, false, `${label}: C inspect visible`);
        assert.equal(ui.get("meta-filename").textContent, "four.bin.mov", `${label}: C loaded`);

        if (lateSettlement === "reject") {
          deferredB.reject(createAbortError("late selected handle retrieval aborted"));
        } else {
          deferredB.resolve(fileB);
        }
        await new Promise((resolve) => setTimeout(resolve, 25));

        const panels = ui.readPanels();
        assert.equal(panels.lang, lang, `${label}: language`);
        assert.equal(panels.phase, "ready", `${label}: late B must not change C phase`);
        assert.equal(ui.get("inspect-panel").hidden, false, `${label}: C inspect still visible`);
        assert.equal(ui.get("error-panel").hidden, true, `${label}: no READ_ERROR for C`);
        assert.equal(ui.get("cancelled-panel").hidden, true, `${label}: no cancelled panel for C`);
        assert.equal(
          ui.get("meta-filename").textContent,
          "four.bin.mov",
          `${label}: C must not be replaced by late B`,
        );
        assert.notEqual(
          ui.get("meta-filename").textContent,
          "replacement.bin.jpg",
          `${label}: B filename must never take over C`,
        );
        assert.equal(
          /READ_ERROR|获取所选文件失败|Failed to retrieve/.test(panels.visibleText),
          false,
          `${label}: C must not show READ_ERROR`,
        );
        assert.equal(ui.get("save-btn").disabled, false, `${label}: C remains saveable`);

        let anchorClicks = 0;
        ui.setAnchorFactory((anchor) => {
          anchor.click = () => {
            anchorClicks += 1;
            return true;
          };
        });
        ui.setOutputName("r7-c-after-late-b.bin");
        assert.equal(await ui.save(), "success", `${label}: C still saves after late B`);
        assert.equal(anchorClicks, 1, `${label}: exactly one C download initiated`);
        const success = ui.readPanels();
        assert.equal(success.phase, "success", `${label}: success panel`);
        assert.equal(
          success.success.outputBytes,
          lang === "zh-CN" ? "4 字节" : "4 bytes",
          `${label}: C output bytes`,
        );
        assert.equal(success.success.shaValue, FOUR_MOV_SOURCE_SHA256, `${label}: C output sha`);
        assertNoDangerousFsaCalls({ dir, stats: uiStats }, label);
        assert.equal(dir.getEntryCount(), 0, label);
        await assertBlobFileIntact(fileC, 12, FOUR_MOV_GOLDEN_SHA256, `${label}-source-C`);
      });
    }
  }

  // Counterexample C-1: drop with a filesystem handle whose getFile() throws AbortError and
  // no usable dt.files fallback must clear A, render READ_ERROR, and allow 0 downloads.
  for (const lang of R7_SOURCE_LANGS) {
    const label = `save-02-r7-01-C-no-fallback-${lang}`;
    const dir = createMockDirectory();
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
    await withR7MountedUi({ lang, uiEnv }, async (ui) => {
      const fileA = new File([threeBytes], "three.bin.jpg", {
        type: "application/octet-stream",
      });
      assert.equal(await ui.selectViaInput(fileA), "ready", `${label}: A ready`);

      let anchorClicks = 0;
      ui.setAnchorFactory((anchor) => {
        anchor.click = () => {
          anchorClicks += 1;
          return true;
        };
      });

      const dataTransfer = {
        files: [],
        items: [
          {
            kind: "file",
            async getAsFileSystemHandle() {
              return {
                kind: "file",
                name: "replacement.bin.jpg",
                async getFile() {
                  throw createAbortError("drop handle retrieval aborted");
                },
              };
            },
          },
        ],
      };
      ui.get("dropzone").dispatchEvent({ type: "drop", dataTransfer });
      await waitForUiPhase(ui, "error", `${label}: drop getFile failure`);
      assert.equal(ui.get("inspect-panel").hidden, true, `${label}: A inspect panel hidden`);
      assert.equal(ui.get("error-file-note").hidden, true, `${label}: A state cleared`);
      assertR7GetFileReadErrorPanel(ui, lang, label);

      ui.get("save-btn").dispatchEvent({ type: "click" });
      await new Promise((resolve) => setTimeout(resolve, 20));
      assert.equal(anchorClicks, 0, `${label}: stale A must not download after drop failure`);
      assert.equal(ui.readPanels().phase, "error", `${label}: stays in READ_ERROR`);
      assertNoDangerousFsaCalls({ dir, stats: uiStats }, label);
      assert.equal(dir.getEntryCount(), 0, label);
      await assertBlobFileIntact(fileA, 11, THREE_JPG_GOLDEN_SHA256, `${label}-source-A`);
    });
  }

  // Counterexample C-2: when synchronous dt.files provides a valid fallback, the drop path
  // keeps it even if the DataTransfer lists are cleared asynchronously after the await,
  // and loading/saving fallback B succeeds normally.
  for (const lang of R7_SOURCE_LANGS) {
    const label = `save-02-r7-01-C-fallback-${lang}`;
    const dir = createMockDirectory();
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
    await withR7MountedUi({ lang, uiEnv }, async (ui) => {
      const fileA = new File([threeBytes], "three.bin.jpg", {
        type: "application/octet-stream",
      });
      assert.equal(await ui.selectViaInput(fileA), "ready", `${label}: A ready`);
      const fileB = new File([fourBytes], "four.bin.mov", {
        type: "application/octet-stream",
      });

      const dataTransfer = {
        files: [fileB],
        items: [
          {
            kind: "file",
            async getAsFileSystemHandle() {
              await new Promise((resolve) => setTimeout(resolve, 15));
              dataTransfer.files = [];
              dataTransfer.items = [];
              return {
                kind: "file",
                name: "replacement.bin.jpg",
                async getFile() {
                  throw createAbortError("drop handle retrieval aborted");
                },
              };
            },
          },
        ],
      };
      ui.get("dropzone").dispatchEvent({ type: "drop", dataTransfer });
      await waitForUiPhase(ui, "ready", `${label}: fallback B loads`);
      assert.equal(dataTransfer.files.length, 0, `${label}: dt.files cleared after await`);
      assert.equal(dataTransfer.items.length, 0, `${label}: dt.items cleared after await`);
      assert.equal(ui.get("inspect-panel").hidden, false, `${label}: fallback inspect visible`);
      assert.equal(ui.get("error-panel").hidden, true, `${label}: no READ_ERROR with fallback`);
      assert.equal(ui.get("meta-filename").textContent, "four.bin.mov", `${label}: fallback B loaded`);
      assert.equal(ui.get("save-btn").disabled, false, `${label}: fallback B saveable`);

      let anchorClicks = 0;
      ui.setAnchorFactory((anchor) => {
        anchor.click = () => {
          anchorClicks += 1;
          return true;
        };
      });
      ui.setOutputName("r7-drop-fallback.bin");
      assert.equal(await ui.save(), "success", `${label}: fallback B saves`);
      assert.equal(anchorClicks, 1, `${label}: fallback B download initiated once`);
      const panels = ui.readPanels();
      assert.equal(
        panels.success.outputBytes,
        lang === "zh-CN" ? "4 字节" : "4 bytes",
        `${label}: fallback B output bytes`,
      );
      assert.equal(panels.success.shaValue, FOUR_MOV_SOURCE_SHA256, `${label}: fallback B sha`);
      assertNoDangerousFsaCalls({ dir, stats: uiStats }, label);
      assert.equal(dir.getEntryCount(), 0, label);
      await assertBlobFileIntact(fileA, 11, THREE_JPG_GOLDEN_SHA256, `${label}-source-A`);
      await assertBlobFileIntact(fileB, 12, FOUR_MOV_GOLDEN_SHA256, `${label}-source-B`);
    });
  }

  // Contrast: showOpenFilePicker() itself rejecting with AbortError is genuine picker
  // cancellation and must retain A as ready and saveable in both languages.
  for (const lang of R7_SOURCE_LANGS) {
    const label = `save-02-r7-01-picker-cancel-retains-A-${lang}`;
    const dir = createMockDirectory();
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
    await withR7MountedUi({ lang, uiEnv }, async (ui) => {
      const fileA = new File([threeBytes], "three.bin.jpg", {
        type: "application/octet-stream",
      });
      assert.equal(await ui.selectViaInput(fileA), "ready", `${label}: A ready`);

      let pickerCalls = 0;
      ui.window.showOpenFilePicker = async () => {
        pickerCalls += 1;
        const err = new Error("The user aborted a request.");
        err.name = "AbortError";
        throw err;
      };
      ui.get("pick-primary-btn").dispatchEvent({ type: "click" });
      await waitFor(() => pickerCalls === 1, `${label}: picker cancellation called`);
      await new Promise((resolve) => setTimeout(resolve, 20));

      const ready = ui.readPanels();
      assert.equal(ready.lang, lang, `${label}: language`);
      assert.equal(ready.phase, "ready", `${label}: picker cancel retains A`);
      assert.equal(ui.get("inspect-panel").hidden, false, `${label}: A inspect visible`);
      assert.equal(ui.get("error-panel").hidden, true, `${label}: no READ_ERROR on picker cancel`);
      assert.equal(ui.get("meta-filename").textContent, "three.bin.jpg", `${label}: A retained`);

      let anchorClicks = 0;
      ui.setAnchorFactory((anchor) => {
        anchor.click = () => {
          anchorClicks += 1;
          return true;
        };
      });
      ui.setOutputName("r7-retained-a.bin");
      assert.equal(await ui.save(), "success", `${label}: retained A saves`);
      assert.equal(anchorClicks, 1, `${label}: retained A download initiated once`);
      const panels = ui.readPanels();
      assert.equal(
        panels.success.outputBytes,
        lang === "zh-CN" ? "3 字节" : "3 bytes",
        `${label}: retained A output bytes`,
      );
      assert.equal(panels.success.shaValue, THREE_JPG_SOURCE_SHA256, `${label}: retained A sha`);
      assertNoDangerousFsaCalls({ dir, stats: uiStats }, label);
      assert.equal(dir.getEntryCount(), 0, label);
      await assertBlobFileIntact(fileA, 11, THREE_JPG_GOLDEN_SHA256, `${label}-source-A`);
    });
  }
});

test("SAVE-02-R7-02: classifySaveLifecycleOutcome preserves raw creationRequested and enforces 512/512 raw-input flag consistency", () => {
  // Minimal counterexample from the R6 ruling: contradictory creation evidence must never
  // be normalized into a successful write, with either deliveryInitiated value.
  for (const deliveryInitiated of [false, true]) {
    const label = `r7-02-contradictory-delivery-${deliveryInitiated}`;
    const result = classifySaveLifecycleOutcome({
      creationRequested: false,
      creationConfirmed: true,
      writableOpened: true,
      writeCompleted: true,
      deliveryInitiated,
    });
    assert.equal(result.outcome, "error", `${label}: outcome`);
    assert.notEqual(result.outcome, "saved", `${label}: never saved`);
    assert.notEqual(result.outcome, "download-initiated", `${label}: never download-initiated`);
    assert.equal(result.targetState, SAVE_TARGET_STATE.POSSIBLE_LEFTOVER, `${label}: targetState`);
    assert.notEqual(
      result.targetState,
      SAVE_TARGET_STATE.WRITTEN_COMPLETE,
      `${label}: never written_complete`,
    );
    assert.equal(result.cleanupVerified, false, `${label}: cleanupVerified`);
    assert.equal(result.creationRequested, false, `${label}: raw creationRequested preserved`);
    assert.equal(result.creationConfirmed, true, `${label}: raw creationConfirmed preserved`);
    assert.notEqual(result.cancelKind, "picker", `${label}: never picker cancel`);
  }

  // Explicit full positive saved example.
  {
    const saved = classifySaveLifecycleOutcome({
      creationRequested: true,
      creationConfirmed: true,
      writableOpened: true,
      writeCompleted: true,
    });
    assert.equal(saved.outcome, "saved");
    assert.equal(saved.targetState, SAVE_TARGET_STATE.WRITTEN_COMPLETE);
    assert.equal(saved.cleanupVerified, true);
    assert.equal(saved.creationRequested, true);
    assert.equal(saved.creationConfirmed, true);
    assert.equal(saved.writableOpened, true);
    assert.equal(saved.abortCompleted, false);
    assert.equal(saved.removalConfirmed, false);
    assert.equal(saved.cancelKind, null);
    assert.equal(saved.errorCode, null);
    assert.equal(saved.cleanupError, null);
  }

  // Explicit pure-download positive example.
  {
    const download = classifySaveLifecycleOutcome({ deliveryInitiated: true });
    assert.equal(download.outcome, "download-initiated");
    assert.equal(download.targetState, SAVE_TARGET_STATE.DOWNLOAD_INITIATED);
    assert.equal(download.cleanupVerified, true);
    assert.equal(download.creationRequested, false);
    assert.equal(download.creationConfirmed, false);
    assert.equal(download.writableOpened, false);
    assert.equal(download.abortCompleted, false);
    assert.equal(download.removalConfirmed, false);
    assert.equal(download.cancelKind, null);
    assert.equal(download.errorCode, null);
    assert.equal(download.cleanupError, null);
  }

  const NINE_RAW_FLAGS = Object.freeze([
    "creationRequested",
    "creationConfirmed",
    "writableOpened",
    "abortCompleted",
    "removalConfirmed",
    "deliveryInitiated",
    "writeCompleted",
    "pickerCancelled",
    "userCancelRequested",
  ]);
  const maskForRaw = (raw) =>
    NINE_RAW_FLAGS.reduce((mask, flag, index) => mask | (raw[flag] ? 1 << index : 0), 0);
  const rawFromMask = (mask) => {
    const raw = {};
    for (let index = 0; index < NINE_RAW_FLAGS.length; index += 1) {
      raw[NINE_RAW_FLAGS[index]] = Boolean((mask >> index) & 1);
    }
    return raw;
  };

  const expectedSavedRaw = {
    creationRequested: true,
    creationConfirmed: true,
    writableOpened: true,
    abortCompleted: false,
    removalConfirmed: false,
    deliveryInitiated: false,
    writeCompleted: true,
    pickerCancelled: false,
    userCancelRequested: false,
  };
  const expectedDownloadRaw = {
    creationRequested: false,
    creationConfirmed: false,
    writableOpened: false,
    abortCompleted: false,
    removalConfirmed: false,
    deliveryInitiated: true,
    writeCompleted: false,
    pickerCancelled: false,
    userCancelRequested: false,
  };

  const savedMasks = [];
  const downloadMasks = [];
  let totalCombinations = 0;
  let requestedButUnconfirmed = 0;
  let confirmedWithoutRequest = 0;

  for (let mask = 0; mask < 512; mask += 1) {
    const raw = rawFromMask(mask);
    const label = `mask=${mask} raw=${JSON.stringify(raw)}`;
    const result = classifySaveLifecycleOutcome({ ...raw });
    totalCombinations += 1;

    // Strictly verify raw caller-supplied creation evidence is preserved (never rewritten).
    assert.equal(
      result.creationRequested,
      raw.creationRequested,
      `${label}: creationRequested must equal raw input`,
    );
    assert.equal(
      result.creationConfirmed,
      raw.creationConfirmed,
      `${label}: creationConfirmed must equal raw input`,
    );

    if (result.outcome === "saved") {
      savedMasks.push(mask);
      assert.equal(
        mask,
        maskForRaw(expectedSavedRaw),
        `${label}: saved must hold only under the unique raw saved flag set`,
      );
      assert.equal(result.targetState, SAVE_TARGET_STATE.WRITTEN_COMPLETE, label);
      assert.equal(result.cleanupVerified, true, label);
      assert.equal(result.cancelKind, null, label);
      assert.equal(result.errorCode, null, label);
    }
    if (result.outcome === "download-initiated") {
      downloadMasks.push(mask);
      assert.equal(
        mask,
        maskForRaw(expectedDownloadRaw),
        `${label}: download-initiated must hold only under the unique raw download flag set`,
      );
      assert.equal(result.targetState, SAVE_TARGET_STATE.DOWNLOAD_INITIATED, label);
      assert.equal(result.cleanupVerified, true, label);
      assert.equal(result.cancelKind, null, label);
      assert.equal(result.errorCode, null, label);
    }

    // All 128 raw `creationRequested=true, creationConfirmed=false` combinations.
    if (raw.creationRequested && !raw.creationConfirmed) {
      requestedButUnconfirmed += 1;
      assert.equal(result.targetState, SAVE_TARGET_STATE.POSSIBLE_LEFTOVER, `${label}: unconfirmed leftover`);
      assert.equal(result.cleanupVerified, false, `${label}: unconfirmed cleanupVerified`);
      assert.notEqual(result.outcome, "saved", `${label}: unconfirmed never saved`);
      assert.notEqual(result.outcome, "download-initiated", `${label}: unconfirmed never download`);
      assert.notEqual(result.cancelKind, "picker", `${label}: unconfirmed never picker cancel`);
    }

    // All 128 raw `creationRequested=false, creationConfirmed=true` combinations.
    if (!raw.creationRequested && raw.creationConfirmed) {
      confirmedWithoutRequest += 1;
      assert.equal(result.outcome, "error", `${label}: contradictory creation must be error`);
      assert.equal(result.targetState, SAVE_TARGET_STATE.POSSIBLE_LEFTOVER, `${label}: contradictory leftover`);
      assert.equal(result.cleanupVerified, false, `${label}: contradictory cleanupVerified`);
      assert.notEqual(result.outcome, "saved", `${label}: contradictory never saved`);
      assert.notEqual(result.outcome, "download-initiated", `${label}: contradictory never download`);
      assert.notEqual(result.cancelKind, "picker", `${label}: contradictory never picker cancel`);
    }
  }

  assert.equal(totalCombinations, 512, "must exhaust all 2^9 raw flag combinations");
  assert.equal(requestedButUnconfirmed, 128, "must cover all 128 requested-but-unconfirmed masks");
  assert.equal(confirmedWithoutRequest, 128, "must cover all 128 confirmed-without-request masks");
  assert.equal(savedMasks.length, 1, "exactly one raw combination may return saved");
  assert.deepEqual(savedMasks, [maskForRaw(expectedSavedRaw)]);
  assert.deepEqual(rawFromMask(savedMasks[0]), expectedSavedRaw);
  assert.equal(
    downloadMasks.length,
    1,
    "exactly one raw combination may return download-initiated",
  );
  assert.deepEqual(downloadMasks, [maskForRaw(expectedDownloadRaw)]);
  assert.deepEqual(rawFromMask(downloadMasks[0]), expectedDownloadRaw);
});

const R8_SOURCE_LANGS = Object.freeze(["zh-CN", "en"]);

const THIRTYONE_MP4_SOURCE_PATH = path.join(
  GOLDEN_ROOT,
  "sources/cases/04-thirtyone-mp4/thirtyone.bin",
);
const THIRTYONE_MP4_GOLDEN_PATH = path.join(
  GOLDEN_ROOT,
  "outputs/cases/04-thirtyone-mp4/thirtyone.bin.mp4",
);
const THIRTYONE_MP4_SOURCE_SHA256 =
  "4f23c2ca8c5c962e50cd31e221bfb6d0adca19111dca8e0c62598ff146dd19c4";
const THIRTYONE_MP4_GOLDEN_SHA256 =
  "2148da40ae6b98317f7fc5af839c76de76809d3a1e3e372f5dd32aa550587d0a";

function loadThirtyOneMp4Fixture() {
  const original = new Uint8Array(fs.readFileSync(THIRTYONE_MP4_SOURCE_PATH));
  const disguised = new Uint8Array(fs.readFileSync(THIRTYONE_MP4_GOLDEN_PATH));
  assert.equal(original.byteLength, 31, "04-thirtyone-mp4 plain source must be 31 B");
  assert.equal(disguised.byteLength, 67, "04-thirtyone-mp4 disguised fixture must be 67 B");
  assert.equal(cryptoHash(original), THIRTYONE_MP4_SOURCE_SHA256);
  assert.equal(cryptoHash(disguised), THIRTYONE_MP4_GOLDEN_SHA256);
  return { original, disguised };
}

function installAnchorClickCounter(ui) {
  const counter = { clicks: 0 };
  ui.setAnchorFactory((anchor) => {
    anchor.click = () => {
      counter.clicks += 1;
      return true;
    };
  });
  return counter;
}

test("SAVE-02-R8-01: handle-less file drop failures clear stale A, ignore stale pending B, honor file fallbacks, and preserve A on plain text drops (zh-CN & en)", async () => {
  const three = loadThreeJpgFixture();
  const thirty = loadThirtyOneMp4Fixture();
  const threeBytes = Uint8Array.from(three.disguised);
  const thirtyBytes = Uint8Array.from(thirty.disguised);

  for (const lang of R8_SOURCE_LANGS) {
    const dir = createMockDirectory();
    const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
    await withR7MountedUi({ lang, uiEnv }, async (ui) => {
      const anchor = installAnchorClickCounter(ui);
      const fileA = new File([threeBytes], "three.bin.jpg", {
        type: "application/octet-stream",
      });
      const fileB = new File([thirtyBytes], "thirtyone.bin.mp4", {
        type: "application/octet-stream",
      });

      // 1a: handle-less file drop whose getAsFile() returns null must clear stale A, disable
      // saving, show bilingual READ_ERROR, and never download A's 3 B output.
      {
        const label = `save-02-r8-01-1a-${lang}`;
        anchor.clicks = 0;
        assert.equal(await ui.selectViaInput(fileA), "ready", `${label}: A ready`);
        ui.get("dropzone").dispatchEvent({
          type: "drop",
          dataTransfer: {
            files: [],
            items: [{ kind: "file", getAsFile() { return null; } }],
          },
        });
        await waitForUiPhase(ui, "error", `${label}: handle-less drop failure`);
        assertR7GetFileReadErrorPanel(ui, lang, label);
        assert.equal(ui.get("error-file-note").hidden, true, `${label}: stale A cleared`);
        assert.equal(ui.get("inspecting-panel").hidden, true, `${label}: not stuck inspecting`);
        assert.equal(ui.get("save-btn").disabled, true, `${label}: save disabled`);
        ui.get("save-btn").dispatchEvent({ type: "click" });
        await new Promise((resolve) => setTimeout(resolve, 20));
        assert.equal(anchor.clicks, 0, `${label}: stale A must never download`);
        assert.equal(ui.readPanels().phase, "error", `${label}: stays READ_ERROR`);
        assertNoDangerousFsaCalls({ dir, stats: uiStats }, label);
        assert.equal(dir.getEntryCount(), 0, label);
        await assertBlobFileIntact(fileA, 11, THREE_JPG_GOLDEN_SHA256, `${label}-A`);
      }

      // 1b: getAsFile() throwing NotReadableError must not escape as an uncaught exception;
      // it clears stale A, shows READ_ERROR, and allows zero downloads.
      {
        const label = `save-02-r8-01-1b-${lang}`;
        anchor.clicks = 0;
        assert.equal(await ui.selectViaInput(fileA), "ready", `${label}: A ready`);
        const unhandled = [];
        const onUnhandled = (reason) => unhandled.push(reason);
        process.on("unhandledRejection", onUnhandled);
        try {
          assert.doesNotThrow(
            () =>
              ui.get("dropzone").dispatchEvent({
                type: "drop",
                dataTransfer: {
                  files: [],
                  items: [
                    {
                      kind: "file",
                      getAsFile() {
                        throw Object.assign(new Error("unreadable"), {
                          name: "NotReadableError",
                        });
                      },
                    },
                  ],
                },
              }),
            `${label}: drop listener must not throw synchronously`,
          );
          await waitForUiPhase(ui, "error", `${label}: getAsFile exception drop`);
          await new Promise((resolve) => setTimeout(resolve, 20));
        } finally {
          process.off("unhandledRejection", onUnhandled);
        }
        assert.equal(unhandled.length, 0, `${label}: no unhandled rejection`);
        assertR7GetFileReadErrorPanel(ui, lang, label);
        assert.equal(ui.get("error-file-note").hidden, true, `${label}: stale A cleared`);
        assert.equal(ui.get("save-btn").disabled, true, `${label}: save disabled`);
        ui.get("save-btn").dispatchEvent({ type: "click" });
        await new Promise((resolve) => setTimeout(resolve, 20));
        assert.equal(anchor.clicks, 0, `${label}: zero downloads`);
        assert.equal(ui.readPanels().phase, "error", `${label}: stays READ_ERROR`);
        assertNoDangerousFsaCalls({ dir, stats: uiStats }, label);
        assert.equal(dir.getEntryCount(), 0, label);
        await assertBlobFileIntact(fileA, 11, THREE_JPG_GOLDEN_SHA256, `${label}-A`);
      }

      // 1c: a handle-less drop failure while an older B handle.getFile() is pending must
      // invalidate B; B's late resolution can never restore/overwrite READ_ERROR.
      for (const pendingMode of ["picker", "drop-handle"]) {
        const label = `save-02-r8-01-1c-${pendingMode}-${lang}`;
        anchor.clicks = 0;
        assert.equal(await ui.selectViaInput(fileA), "ready", `${label}: A ready`);
        const deferredB = createRejectableDeferred();
        let handleGetFileCalls = 0;
        const handleB = {
          kind: "file",
          name: "replacement.bin.jpg",
          getFile() {
            handleGetFileCalls += 1;
            return deferredB.promise;
          },
        };
        if (pendingMode === "picker") {
          let pickerCalls = 0;
          ui.window.showOpenFilePicker = async () => {
            pickerCalls += 1;
            return [handleB];
          };
          ui.get("pick-primary-btn").dispatchEvent({ type: "click" });
          await waitFor(
            () =>
              pickerCalls === 1 &&
              handleGetFileCalls === 1 &&
              !ui.get("inspecting-panel").hidden,
            `${label}: B getFile pending`,
          );
        } else {
          ui.get("dropzone").dispatchEvent({
            type: "drop",
            dataTransfer: {
              files: [],
              items: [{ kind: "file", async getAsFileSystemHandle() { return handleB; } }],
            },
          });
          await waitFor(
            () => handleGetFileCalls === 1 && !ui.get("inspecting-panel").hidden,
            `${label}: B drop handle getFile pending`,
          );
        }
        assert.equal(ui.get("inspect-panel").hidden, true, `${label}: A cleared while B pending`);
        ui.get("dropzone").dispatchEvent({
          type: "drop",
          dataTransfer: {
            files: [],
            items: [{ kind: "file", getAsFile() { return null; } }],
          },
        });
        await waitForUiPhase(ui, "error", `${label}: handle-less drop failure`);
        assertR7GetFileReadErrorPanel(ui, lang, label);
        assert.equal(ui.get("error-file-note").hidden, true, `${label}: stale A cleared`);
        deferredB.resolve(
          new File([thirtyBytes], "replacement.bin.mp4", {
            type: "application/octet-stream",
          }),
        );
        await new Promise((resolve) => setTimeout(resolve, 25));
        assertR7GetFileReadErrorPanel(ui, lang, label);
        assert.notEqual(
          ui.get("meta-filename").textContent,
          "replacement.bin.mp4",
          `${label}: late B must not restore filename`,
        );
        assert.equal(ui.get("save-btn").disabled, true, `${label}: save stays disabled`);
        ui.get("save-btn").dispatchEvent({ type: "click" });
        await new Promise((resolve) => setTimeout(resolve, 20));
        assert.equal(anchor.clicks, 0, `${label}: zero downloads`);
        assert.equal(ui.readPanels().phase, "error", `${label}: stays READ_ERROR`);
        assertNoDangerousFsaCalls({ dir, stats: uiStats }, label);
        assert.equal(dir.getEntryCount(), 0, label);
        await assertBlobFileIntact(fileA, 11, THREE_JPG_GOLDEN_SHA256, `${label}-A`);
      }

      // 1d: without getAsFileSystemHandle(), a valid dt.files or item.getAsFile() fallback B
      // loads normally and saves its 31 B original output.
      for (const fallbackChannel of ["dt.files", "item.getAsFile"]) {
        const label = `save-02-r8-01-1d-${fallbackChannel}-${lang}`;
        anchor.clicks = 0;
        assert.equal(await ui.selectViaInput(fileA), "ready", `${label}: A ready`);
        const dataTransfer =
          fallbackChannel === "dt.files"
            ? {
                files: [fileB],
                items: [{ kind: "file", getAsFile() { return null; } }],
              }
            : {
                files: [],
                items: [{ kind: "file", getAsFile() { return fileB; } }],
              };
        ui.get("dropzone").dispatchEvent({ type: "drop", dataTransfer });
        await waitForUiPhase(ui, "ready", `${label}: fallback B ready`);
        assert.equal(ui.get("inspect-panel").hidden, false, `${label}: B inspect visible`);
        assert.equal(ui.get("error-panel").hidden, true, `${label}: no READ_ERROR for B`);
        assert.equal(ui.get("meta-filename").textContent, "thirtyone.bin.mp4", `${label}: B loaded`);
        assert.equal(ui.get("save-btn").disabled, false, `${label}: B saveable`);
        ui.setOutputName(`r8-01-${fallbackChannel}-${lang}.bin`);
        assert.equal(await ui.save(), "success", `${label}: B saves`);
        assert.equal(anchor.clicks, 1, `${label}: B download initiated once`);
        const success = ui.readPanels();
        assert.equal(success.success.outputBytes, lang === "zh-CN" ? "31 字节" : "31 bytes", label);
        assert.equal(success.success.shaValue, THIRTYONE_MP4_SOURCE_SHA256, label);
        assertNoDangerousFsaCalls({ dir, stats: uiStats }, label);
        assert.equal(dir.getEntryCount(), 0, label);
        await assertBlobFileIntact(fileA, 11, THREE_JPG_GOLDEN_SHA256, `${label}-A`);
        await assertBlobFileIntact(fileB, 67, THIRTYONE_MP4_GOLDEN_SHA256, `${label}-B`);
      }

      // 1e: plain text/plain drops are not file drops and must preserve loaded A as ready.
      {
        const label = `save-02-r8-01-1e-${lang}`;
        anchor.clicks = 0;
        assert.equal(await ui.selectViaInput(fileA), "ready", `${label}: A ready`);
        ui.get("dropzone").dispatchEvent({
          type: "drop",
          dataTransfer: {
            files: [],
            items: [{ kind: "string", type: "text/plain" }],
          },
        });
        await new Promise((resolve) => setTimeout(resolve, 20));
        const panels = ui.readPanels();
        assert.equal(panels.lang, lang, `${label}: language`);
        assert.equal(panels.phase, "ready", `${label}: plain text drop preserves A`);
        assert.equal(ui.get("inspect-panel").hidden, false, `${label}: A inspect visible`);
        assert.equal(ui.get("error-panel").hidden, true, `${label}: no READ_ERROR for A`);
        assert.equal(ui.get("meta-filename").textContent, "three.bin.jpg", `${label}: A retained`);
        assert.equal(ui.get("save-btn").disabled, false, `${label}: A saveable`);
        ui.setOutputName("r8-01-plain-text-retains-a.bin");
        assert.equal(await ui.save(), "success", `${label}: retained A saves`);
        assert.equal(anchor.clicks, 1, `${label}: A download initiated once`);
        const success = ui.readPanels();
        assert.equal(success.success.outputBytes, lang === "zh-CN" ? "3 字节" : "3 bytes", label);
        assert.equal(success.success.shaValue, THREE_JPG_SOURCE_SHA256, label);
        assertNoDangerousFsaCalls({ dir, stats: uiStats }, label);
        assert.equal(dir.getEntryCount(), 0, label);
        await assertBlobFileIntact(fileA, 11, THREE_JPG_GOLDEN_SHA256, `${label}-A`);
      }
    });
  }
});

test("SAVE-02-R8-02: every re-select entry cancels without clearing A, stale picker settlements are discarded, and null getFile() shows READ_ERROR (zh-CN & en)", async () => {
  const three = loadThreeJpgFixture();
  const thirty = loadThirtyOneMp4Fixture();
  const threeBytes = Uint8Array.from(three.disguised);
  const thirtyBytes = Uint8Array.from(thirty.disguised);
  const makeFileA = () =>
    new File([threeBytes], "three.bin.jpg", { type: "application/octet-stream" });

  for (const lang of R8_SOURCE_LANGS) {
    // 2a: native picker cancel, SecurityError fallback input cancel, and fallback button
    // cancel all keep loaded A ready and saveable.
    {
      const label = `save-02-r8-02-2a-${lang}`;
      const dir = createMockDirectory();
      const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
      await withR7MountedUi({ lang, uiEnv }, async (ui) => {
        const anchor = installAnchorClickCounter(ui);
        const fileA = makeFileA();
        assert.equal(await ui.selectViaInput(fileA), "ready", `${label}: A ready`);

        let pickerCalls = 0;
        ui.window.showOpenFilePicker = async () => {
          pickerCalls += 1;
          const err = new Error("The user aborted a request.");
          err.name = "AbortError";
          throw err;
        };
        ui.get("inspect-choose-another-btn").dispatchEvent({ type: "click" });
        await waitFor(() => pickerCalls === 1, `${label}: native picker called`);
        await new Promise((resolve) => setTimeout(resolve, 20));
        let panels = ui.readPanels();
        assert.equal(panels.lang, lang, `${label}: language`);
        assert.equal(panels.phase, "ready", `${label}: native cancel retains A`);
        assert.equal(ui.get("inspect-panel").hidden, false, `${label}: A inspect visible`);
        assert.equal(ui.get("error-panel").hidden, true, `${label}: no READ_ERROR on cancel`);
        assert.equal(ui.get("meta-filename").textContent, "three.bin.jpg", `${label}: A retained`);
        assert.equal(ui.get("save-btn").disabled, false, `${label}: A saveable after native cancel`);
        ui.setOutputName("r8-02-a-native.bin");
        assert.equal(await ui.save(), "success", `${label}: A saves after native cancel`);
        assert.equal(anchor.clicks, 1, `${label}: A download initiated once`);
        let success = ui.readPanels();
        assert.equal(success.success.outputBytes, lang === "zh-CN" ? "3 字节" : "3 bytes", label);
        assert.equal(success.success.shaValue, THREE_JPG_SOURCE_SHA256, label);

        // SecurityError from showOpenFilePicker falls back to <input>; cancelling that
        // compatible picker must also retain A.
        assert.equal(await ui.selectViaInput(fileA), "ready", `${label}: A ready before fallback`);
        ui.window.showOpenFilePicker = async () => {
          const err = new Error("blocked on file://");
          err.name = "SecurityError";
          throw err;
        };
        let inputClicks = 0;
        const stopObservingFileInputClicks = ui.onFileInputClick(() => {
          inputClicks += 1;
        });
        ui.get("inspect-choose-another-btn").dispatchEvent({ type: "click" });
        await waitFor(() => inputClicks === 1, `${label}: SecurityError fallback input click`);
        await new Promise((resolve) => setTimeout(resolve, 20));
        panels = ui.readPanels();
        assert.equal(panels.phase, "ready", `${label}: fallback input cancel retains A`);
        assert.equal(ui.get("inspect-panel").hidden, false, `${label}: A inspect visible`);
        assert.equal(ui.get("error-panel").hidden, true, `${label}: no READ_ERROR on fallback cancel`);
        assert.equal(ui.get("meta-filename").textContent, "three.bin.jpg", `${label}: A retained`);
        assert.equal(ui.get("save-btn").disabled, false, `${label}: A saveable after fallback cancel`);
        anchor.clicks = 0;
        ui.setOutputName("r8-02-a-fallback.bin");
        assert.equal(await ui.save(), "success", `${label}: A saves after fallback cancel`);
        assert.equal(anchor.clicks, 1, `${label}: A download initiated once`);
        success = ui.readPanels();
        assert.equal(success.success.outputBytes, lang === "zh-CN" ? "3 字节" : "3 bytes", label);
        assert.equal(success.success.shaValue, THREE_JPG_SOURCE_SHA256, label);

        // Fallback picker button also opens the compatible <input>; cancel retains A.
        assert.equal(await ui.selectViaInput(fileA), "ready", `${label}: A ready before fallback btn`);
        const clicksBefore = inputClicks;
        ui.get("pick-fallback-btn").dispatchEvent({ type: "click" });
        await waitFor(() => inputClicks === clicksBefore + 1, `${label}: fallback button input click`);
        await new Promise((resolve) => setTimeout(resolve, 20));
        panels = ui.readPanels();
        assert.equal(panels.phase, "ready", `${label}: fallback button cancel retains A`);
        assert.equal(ui.get("meta-filename").textContent, "three.bin.jpg", `${label}: A retained`);
        assert.equal(ui.get("save-btn").disabled, false, `${label}: A saveable`);
        anchor.clicks = 0;
        ui.setOutputName("r8-02-a-fallback-btn.bin");
        assert.equal(await ui.save(), "success", `${label}: A saves after fallback button cancel`);
        assert.equal(anchor.clicks, 1, `${label}: A download initiated once`);
        stopObservingFileInputClicks();
        assertNoDangerousFsaCalls({ dir, stats: uiStats }, label);
        assert.equal(dir.getEntryCount(), 0, label);
        await assertBlobFileIntact(fileA, 11, THREE_JPG_GOLDEN_SHA256, `${label}-A`);
      });
    }

    // 2b: choosing another file from cancelled / success / error panels and then cancelling
    // the picker keeps both the current panel state and loaded A (never clears to idle).
    for (const panelKind of ["cancelled", "success", "error"]) {
      const label = `save-02-r8-02-2b-${panelKind}-${lang}`;
      const dir = createMockDirectory();
      const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
      const cancelledOutcome = {
        ok: false,
        outcome: "cancelled",
        cancelKind: "user-cancel",
        targetState: SAVE_TARGET_STATE.NOT_CREATED,
        cleanupVerified: true,
        creationRequested: false,
        creationConfirmed: false,
        writableOpened: false,
        abortCompleted: false,
        removalConfirmed: false,
        abortError: null,
        removeError: null,
        cleanupError: null,
        targetName: `r8-02-${panelKind}.bin`,
      };
      const errorToThrow = Object.assign(new Error("mock save failure"), {
        code: "WRITE_ERROR",
        outcome: "error",
        targetState: "not_created",
        cleanupVerified: true,
        creationRequested: false,
        creationConfirmed: false,
        writableOpened: false,
        abortCompleted: false,
        removalConfirmed: false,
        abortError: null,
        removeError: null,
        cleanupError: null,
        targetName: `r8-02-${panelKind}.bin`,
      });
      await withR7MountedUi({ lang, uiEnv }, async (ui) => {
        const anchor = installAnchorClickCounter(ui);
        const fileA = makeFileA();
        assert.equal(await ui.selectViaInput(fileA), "ready", `${label}: A ready`);
        ui.setOutputName(`r8-02-${panelKind}.bin`);
        if (panelKind === "cancelled") {
          assert.equal(
            await withPatchedSaveReveal(
              async () => cancelledOutcome,
              () => ui.save(),
            ),
            "cancelled",
            `${label}: cancelled panel reached`,
          );
        } else if (panelKind === "error") {
          assert.equal(
            await withPatchedSaveReveal(
              async () => {
                throw errorToThrow;
              },
              () => ui.save(),
            ),
            "error",
            `${label}: error panel reached`,
          );
        } else {
          assert.equal(await ui.save(), "success", `${label}: success panel reached`);
        }
        assert.equal(ui.readPanels().phase, panelKind, `${label}: ${panelKind} panel visible`);

        let pickerCalls = 0;
        ui.window.showOpenFilePicker = async () => {
          pickerCalls += 1;
          const err = new Error("The user aborted a request.");
          err.name = "AbortError";
          throw err;
        };
        const chooseButtonId =
          panelKind === "cancelled"
            ? "cancelled-choose-btn"
            : panelKind === "success"
              ? "success-pick-next-btn"
              : "error-choose-btn";
        ui.get(chooseButtonId).dispatchEvent({ type: "click" });
        await waitFor(() => pickerCalls === 1, `${label}: picker launched`);
        await new Promise((resolve) => setTimeout(resolve, 20));
        const panels = ui.readPanels();
        assert.equal(panels.lang, lang, `${label}: language`);
        assert.equal(panels.phase, panelKind, `${label}: cancel retains ${panelKind} state`);
        assert.equal(ui.get("inspect-panel").hidden, true, `${label}: not reset to idle`);
        assert.equal(ui.get("inspecting-panel").hidden, true, `${label}: not inspecting`);

        const restoreButtonId =
          panelKind === "cancelled"
            ? "cancelled-retry-btn"
            : panelKind === "success"
              ? "success-reinspect-btn"
              : "error-retry-btn";
        ui.get(restoreButtonId).dispatchEvent({ type: "click" });
        assert.equal(ui.readPanels().phase, "ready", `${label}: A still loaded after cancel`);
        assert.equal(ui.get("meta-filename").textContent, "three.bin.jpg", `${label}: A retained`);
        assert.equal(ui.get("save-btn").disabled, false, `${label}: A saveable`);
        anchor.clicks = 0;
        ui.setOutputName(`r8-02-${panelKind}-after.bin`);
        assert.equal(await ui.save(), "success", `${label}: retained A saves`);
        assert.equal(anchor.clicks, 1, `${label}: retained A download initiated once`);
        const success = ui.readPanels();
        assert.equal(success.success.outputBytes, lang === "zh-CN" ? "3 字节" : "3 bytes", label);
        assert.equal(success.success.shaValue, THREE_JPG_SOURCE_SHA256, label);
        assertNoDangerousFsaCalls({ dir, stats: uiStats }, label);
        assert.equal(dir.getEntryCount(), 0, label);
        await assertBlobFileIntact(fileA, 11, THREE_JPG_GOLDEN_SHA256, `${label}-A`);
      });
    }

    // 2c: a pending native B picker that settles after C is loaded via compatible input or
    // drag-drop must never affect C or invoke late B's getFile()/fallback.
    for (const loadChannel of ["input", "drop"]) {
      for (const lateKind of ["resolve-success", "resolve-getfile-fail", "reject-security"]) {
        const label = `save-02-r8-02-2c-${loadChannel}-${lateKind}-${lang}`;
        const dir = createMockDirectory();
        const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
        await withR7MountedUi({ lang, uiEnv }, async (ui) => {
          const anchor = installAnchorClickCounter(ui);
          const fileA = makeFileA();
          assert.equal(await ui.selectViaInput(fileA), "ready", `${label}: A ready`);
          const fileC = new File([thirtyBytes], "thirtyone.bin.mp4", {
            type: "application/octet-stream",
          });
          const deferredB = createRejectableDeferred();
          let pickerCalls = 0;
          let lateGetFileCalls = 0;
          const lateFileB = new File([threeBytes], "late-b.bin.jpg", {
            type: "application/octet-stream",
          });
          const lateHandleB = {
            kind: "file",
            name: "late-b.bin.jpg",
            async getFile() {
              lateGetFileCalls += 1;
              if (lateKind === "resolve-getfile-fail") {
                throw Object.assign(new Error("late B unreadable"), {
                  name: "NotReadableError",
                });
              }
              return lateFileB;
            },
          };
          ui.window.showOpenFilePicker = () => {
            pickerCalls += 1;
            return deferredB.promise;
          };
          ui.get("inspect-choose-another-btn").dispatchEvent({ type: "click" });
          await waitFor(() => pickerCalls === 1, `${label}: B picker pending`);
          assert.equal(ui.readPanels().phase, "ready", `${label}: A stays ready while B pending`);

          if (loadChannel === "input") {
            assert.equal(await ui.selectViaInput(fileC), "ready", `${label}: C ready via input`);
          } else {
            ui.get("dropzone").dispatchEvent({
              type: "drop",
              dataTransfer: { files: [fileC], items: [] },
            });
            await waitForUiPhase(ui, "ready", `${label}: C ready via drop`);
          }
          assert.equal(ui.get("meta-filename").textContent, "thirtyone.bin.mp4", `${label}: C loaded`);

          let fallbackInputClicks = 0;
          const stopObservingFileInputClicks = ui.onFileInputClick(() => {
            fallbackInputClicks += 1;
          });
          try {
            if (lateKind === "reject-security") {
              deferredB.reject(
                Object.assign(new Error("blocked on file://"), { name: "SecurityError" }),
              );
            } else {
              deferredB.resolve([lateHandleB]);
            }
            await new Promise((resolve) => setTimeout(resolve, 30));
          } finally {
            stopObservingFileInputClicks();
          }
          assert.equal(lateGetFileCalls, 0, `${label}: late B getFile must never be called`);
          assert.equal(fallbackInputClicks, 0, `${label}: late B must not trigger fallback input`);
          const panels = ui.readPanels();
          assert.equal(panels.lang, lang, `${label}: language`);
          assert.equal(panels.phase, "ready", `${label}: C remains ready`);
          assert.equal(ui.get("inspect-panel").hidden, false, `${label}: C inspect visible`);
          assert.equal(ui.get("error-panel").hidden, true, `${label}: no READ_ERROR for C`);
          assert.equal(ui.get("cancelled-panel").hidden, true, `${label}: no cancelled panel for C`);
          assert.equal(
            ui.get("meta-filename").textContent,
            "thirtyone.bin.mp4",
            `${label}: C must not be replaced by late B`,
          );
          assert.notEqual(
            ui.get("meta-filename").textContent,
            "late-b.bin.jpg",
            `${label}: late B filename must never take over C`,
          );
          assert.equal(
            /READ_ERROR|获取所选文件失败|Failed to retrieve/.test(panels.visibleText),
            false,
            `${label}: C must not show READ_ERROR`,
          );
          assert.equal(ui.get("save-btn").disabled, false, `${label}: C remains saveable`);
          ui.setOutputName(`r8-02-c-${loadChannel}-${lateKind}.bin`);
          assert.equal(await ui.save(), "success", `${label}: C saves after late B`);
          assert.equal(anchor.clicks, 1, `${label}: exactly one C download`);
          const success = ui.readPanels();
          assert.equal(success.success.outputBytes, lang === "zh-CN" ? "31 字节" : "31 bytes", label);
          assert.equal(success.success.shaValue, THIRTYONE_MP4_SOURCE_SHA256, label);
          assertNoDangerousFsaCalls({ dir, stats: uiStats }, label);
          assert.equal(dir.getEntryCount(), 0, label);
          await assertBlobFileIntact(fileA, 11, THREE_JPG_GOLDEN_SHA256, `${label}-A`);
          await assertBlobFileIntact(fileC, 67, THIRTYONE_MP4_GOLDEN_SHA256, `${label}-C`);
        });
      }
    }

    // 2d: a native picker handle whose getFile() resolves null clears old A and shows
    // bilingual READ_ERROR instead of hanging in inspecting.
    {
      const label = `save-02-r8-02-2d-${lang}`;
      const dir = createMockDirectory();
      const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
      await withR7MountedUi({ lang, uiEnv }, async (ui) => {
        const anchor = installAnchorClickCounter(ui);
        const fileA = makeFileA();
        assert.equal(await ui.selectViaInput(fileA), "ready", `${label}: A ready`);
        let pickerCalls = 0;
        let getFileCalls = 0;
        ui.window.showOpenFilePicker = async () => {
          pickerCalls += 1;
          return [
            {
              kind: "file",
              name: "null-handle.bin.jpg",
              async getFile() {
                getFileCalls += 1;
                return null;
              },
            },
          ];
        };
        ui.get("pick-primary-btn").dispatchEvent({ type: "click" });
        await waitForUiPhase(ui, "error", `${label}: null getFile READ_ERROR`);
        assert.equal(pickerCalls, 1, `${label}: picker called once`);
        assert.equal(getFileCalls, 1, `${label}: getFile called once`);
        assertR7GetFileReadErrorPanel(ui, lang, label);
        assert.equal(ui.get("error-file-note").hidden, true, `${label}: old A cleared`);
        assert.equal(ui.get("inspecting-panel").hidden, true, `${label}: not stuck inspecting`);
        assert.equal(ui.get("save-btn").disabled, true, `${label}: save disabled`);
        ui.get("save-btn").dispatchEvent({ type: "click" });
        await new Promise((resolve) => setTimeout(resolve, 20));
        assert.equal(anchor.clicks, 0, `${label}: stale A must not download`);
        assert.equal(ui.readPanels().phase, "error", `${label}: stays READ_ERROR`);
        assertNoDangerousFsaCalls({ dir, stats: uiStats }, label);
        assert.equal(dir.getEntryCount(), 0, label);
        await assertBlobFileIntact(fileA, 11, THREE_JPG_GOLDEN_SHA256, `${label}-A`);
      });
    }
  }
});

test("SAVE-02-R8-03: source and delivered offline HTML classifiers agree 512/512, reject all 256 contradictory creation masks, and preserve explicit AbortError cancellation", () => {
  const offlineHtmlPath = path.join(
    REPO_ROOT,
    "web-restorer/dist/1.0.0-rc.1/apate-v1-restorer-offline-1.0.0-rc.1.html",
  );
  const offlineHtml = fs.readFileSync(offlineHtmlPath, "utf8");
  const modsMarker = "const __mods = {";
  const modsStart = offlineHtml.lastIndexOf(modsMarker);
  assert.ok(modsStart > 0, "offline HTML must contain the bundled __mods registry");
  const objStart = modsStart + "const __mods = ".length;
  assert.equal(offlineHtml[objStart], "{", "offline HTML module registry starts with {");
  const endMarker = "\n  };\n  const __cache = Object.create(null);";
  const objEnd = offlineHtml.indexOf(endMarker, objStart);
  assert.ok(objEnd > objStart, "offline HTML must contain the end of the __mods registry");
  const closingMarker = "\n  };";
  assert.equal(
    offlineHtml.slice(objEnd, objEnd + closingMarker.length),
    closingMarker,
    "offline HTML module registry closing marker",
  );
  const objectText = offlineHtml.slice(objStart, objEnd + closingMarker.length);
  const mods = new Function(`"use strict"; const __mods = ${objectText} return __mods;`)();
  const moduleCache = Object.create(null);
  const requireModule = (id) => {
    if (Object.prototype.hasOwnProperty.call(moduleCache, id)) {
      return moduleCache[id];
    }
    const factory = mods[id];
    assert.equal(typeof factory, "function", `offline HTML must define module ${id}`);
    const exp = Object.create(null);
    moduleCache[id] = exp;
    factory(requireModule, exp);
    return exp;
  };
  const htmlSaveModule = requireModule("io/save.js");
  const htmlClassify = htmlSaveModule.classifySaveLifecycleOutcome;
  assert.equal(
    typeof htmlClassify,
    "function",
    "offline HTML must export classifySaveLifecycleOutcome",
  );

  const classifiers = [
    ["src/io/save.js", classifySaveLifecycleOutcome],
    ["offline HTML inline", htmlClassify],
  ];

  const NINE_RAW_FLAGS = Object.freeze([
    "creationRequested",
    "creationConfirmed",
    "writableOpened",
    "abortCompleted",
    "removalConfirmed",
    "deliveryInitiated",
    "writeCompleted",
    "pickerCancelled",
    "userCancelRequested",
  ]);
  const maskForRaw = (raw) =>
    NINE_RAW_FLAGS.reduce((mask, flag, index) => mask | (raw[flag] ? 1 << index : 0), 0);
  const rawFromMask = (mask) => {
    const raw = {};
    for (let index = 0; index < NINE_RAW_FLAGS.length; index += 1) {
      raw[NINE_RAW_FLAGS[index]] = Boolean((mask >> index) & 1);
    }
    return raw;
  };

  const savedMasksByClassifier = new Map(classifiers.map(([name]) => [name, []]));
  const downloadMasksByClassifier = new Map(classifiers.map(([name]) => [name, []]));
  let totalMasks = 0;
  let contradictionCount = 0;

  for (let mask = 0; mask < 512; mask += 1) {
    const raw = Object.freeze(rawFromMask(mask));
    const params = Object.freeze({ ...raw });
    const label = `r8-03 mask=${mask} raw=${JSON.stringify(raw)}`;
    const isContradiction = raw.creationRequested !== raw.creationConfirmed;
    totalMasks += 1;
    if (isContradiction) contradictionCount += 1;

    const results = classifiers.map(([name, classify]) => [name, classify(params)]);
    assert.deepEqual(
      results[1][1],
      results[0][1],
      `${label}: source and offline HTML outputs must match field-by-field`,
    );

    for (const [name, result] of results) {
      assert.equal(
        result.creationRequested,
        raw.creationRequested,
        `${label} [${name}]: raw creationRequested preserved`,
      );
      assert.equal(
        result.creationConfirmed,
        raw.creationConfirmed,
        `${label} [${name}]: raw creationConfirmed preserved`,
      );

      if (result.outcome === "saved") {
        savedMasksByClassifier.get(name).push(mask);
        assert.equal(mask, 71, `${label} [${name}]: saved strictly only at mask 71`);
        assert.equal(result.targetState, SAVE_TARGET_STATE.WRITTEN_COMPLETE, label);
        assert.equal(result.cleanupVerified, true, label);
        assert.equal(result.cancelKind, null, label);
        assert.equal(result.errorCode, null, label);
      }
      if (result.outcome === "download-initiated") {
        downloadMasksByClassifier.get(name).push(mask);
        assert.equal(mask, 32, `${label} [${name}]: download-initiated strictly only at mask 32`);
        assert.equal(result.targetState, SAVE_TARGET_STATE.DOWNLOAD_INITIATED, label);
        assert.equal(result.cleanupVerified, true, label);
        assert.equal(result.cancelKind, null, label);
        assert.equal(result.errorCode, null, label);
      }
      if (isContradiction) {
        assert.equal(result.outcome, "error", `${label} [${name}]: contradictory creation error`);
        assert.equal(
          result.targetState,
          SAVE_TARGET_STATE.POSSIBLE_LEFTOVER,
          `${label} [${name}]: contradictory leftover`,
        );
        assert.equal(result.cleanupVerified, false, `${label} [${name}]: contradictory cleanup`);
      }
    }
  }

  assert.equal(totalMasks, 512, "must exhaust all 512 frozen nine-boolean masks");
  assert.equal(contradictionCount, 256, "must cover all 256 contradictory creation masks");
  for (const [name] of classifiers) {
    assert.deepEqual(
      savedMasksByClassifier.get(name),
      [71],
      `${name}: saved must be strictly 1/512 at mask 71`,
    );
    assert.deepEqual(
      downloadMasksByClassifier.get(name),
      [32],
      `${name}: download-initiated must be strictly 1/512 at mask 32`,
    );
  }

  // Explicitly named counterexample mask 257:
  // creationRequested=true, creationConfirmed=false, userCancelRequested=true.
  const mask257Raw = rawFromMask(257);
  assert.deepEqual(mask257Raw, {
    creationRequested: true,
    creationConfirmed: false,
    writableOpened: false,
    abortCompleted: false,
    removalConfirmed: false,
    deliveryInitiated: false,
    writeCompleted: false,
    pickerCancelled: false,
    userCancelRequested: true,
  });
  assert.equal(maskForRaw(mask257Raw), 257);
  for (const [name, classify] of classifiers) {
    const result = classify(Object.freeze({ ...mask257Raw }));
    assert.equal(
      result.outcome,
      "error",
      `mask=257 [${name}]: pure flag contradiction without abort evidence must be error`,
    );
    assert.equal(result.targetState, SAVE_TARGET_STATE.POSSIBLE_LEFTOVER, `mask=257 [${name}]`);
    assert.equal(result.cleanupVerified, false, `mask=257 [${name}]`);
    assert.equal(result.creationRequested, true, `mask=257 [${name}]: raw creationRequested`);
    assert.equal(result.creationConfirmed, false, `mask=257 [${name}]: raw creationConfirmed`);
    assert.equal(result.cancelKind, null, `mask=257 [${name}]: no cancel claim without abort`);
  }

  // Separate path: an explicit real AbortError with creationRequested=true,
  // creationConfirmed=false, userCancelRequested=true keeps cancelled/possible_leftover.
  const abortError = createAbortError("user cancelled restore");
  assert.equal(abortError.name, "AbortError");
  for (const [name, classify] of classifiers) {
    const cancelled = classify({
      creationRequested: true,
      creationConfirmed: false,
      userCancelRequested: true,
      error: abortError,
    });
    assert.equal(cancelled.outcome, "cancelled", `${name}: explicit AbortError cancellation`);
    assert.equal(
      cancelled.targetState,
      SAVE_TARGET_STATE.POSSIBLE_LEFTOVER,
      `${name}: explicit AbortError leftover`,
    );
    assert.equal(cancelled.cleanupVerified, false, `${name}: explicit AbortError cleanup`);
    assert.equal(cancelled.cancelKind, "user-cancel", `${name}: explicit AbortError cancelKind`);
    assert.equal(cancelled.creationRequested, true, `${name}: explicit AbortError raw requested`);
    assert.equal(cancelled.creationConfirmed, false, `${name}: explicit AbortError raw confirmed`);

    const contradictory = classify({
      creationRequested: false,
      creationConfirmed: true,
      userCancelRequested: true,
      error: abortError,
    });
    assert.equal(
      contradictory.outcome,
      "error",
      `${name}: contradictory creation stays error even with AbortError`,
    );
    assert.equal(
      contradictory.targetState,
      SAVE_TARGET_STATE.POSSIBLE_LEFTOVER,
      `${name}: contradictory AbortError leftover`,
    );
    assert.equal(contradictory.cleanupVerified, false, `${name}: contradictory AbortError cleanup`);
    assert.equal(contradictory.creationRequested, false, `${name}: contradictory raw requested`);
    assert.equal(contradictory.creationConfirmed, true, `${name}: contradictory raw confirmed`);
    assert.equal(contradictory.cancelKind, null, `${name}: contradictory AbortError no cancelKind`);
  }
});

const R9_SOURCE_LANGS = Object.freeze(["zh-CN", "en"]);
const R9_COMPAT_ENTRIES = Object.freeze([
  "fallback-button",
  "security-error",
  "no-native-picker",
]);
const R9_OFFLINE_HTML_PATH = path.join(
  REPO_ROOT,
  "web-restorer/dist/1.0.0-rc.1/apate-v1-restorer-offline-1.0.0-rc.1.html",
);

function loadR9OfflineHtml() {
  const offlineHtml = fs.readFileSync(R9_OFFLINE_HTML_PATH, "utf8");
  assert.ok(
    offlineHtml.includes("function openCompatFileInput()"),
    "offline HTML must bundle R9 isolated compat input launcher",
  );
  assert.ok(
    offlineHtml.includes("data-apate-compat-launch"),
    "offline HTML must bundle per-launch compat input markers",
  );
  assert.equal(
    offlineHtml.includes("els.fileInput.click()"),
    false,
    "offline HTML must not retain R8 shared #file-input click fallback logic",
  );
  return offlineHtml;
}

async function withR9MountedUi({ lang, uiEnv, offlineHtml = null, supportsOpenPicker = true }, fn) {
  const options = {
    lang,
    showDirectoryPicker: uiEnv.showDirectoryPicker,
    showSaveFilePicker: uiEnv.showSaveFilePicker,
    isSecureContext: true,
    ...(supportsOpenPicker === false ? { supportsOpenPicker: false } : {}),
  };
  const ui = offlineHtml
    ? await mountBundledRestorerUiFromHtml(offlineHtml, options)
    : await mountRestorerUi(options);
  try {
    return await fn(ui);
  } finally {
    ui.restore();
  }
}

function assertIsolatedCompatInput(ui, input, label) {
  assert.ok(input, `${label}: captured compat input`);
  assert.equal(input.tagName, "INPUT", `${label}: compat node is input`);
  assert.equal(input.type, "file", `${label}: compat input type=file`);
  assert.notEqual(
    input,
    ui.get("file-input"),
    `${label}: compat input must be isolated from static #file-input`,
  );
  assert.equal(input.parentNode, ui.get("file-input-host"), `${label}: compat input host`);
  assert.equal(ui.get("dropzone").contains(input), false, `${label}: compat input outside dropzone`);
  assert.equal(
    ui.get("file-input-host").contains(input),
    true,
    `${label}: host contains compat input`,
  );
  assert.ok(input.getAttribute("data-apate-compat-launch"), `${label}: launch marker present`);
}

async function launchR9CompatEntry(ui, entry, label) {
  const beforeClicks = ui.getClickedFileInputs().length;
  const clicked = [];
  const stopObserving = ui.onFileInputClick((element) => clicked.push(element));
  try {
    let nativeCalls = 0;
    if (entry === "fallback-button") {
      ui.window.showOpenFilePicker = async () => {
        nativeCalls += 1;
        const err = new Error("The user aborted a request.");
        err.name = "AbortError";
        throw err;
      };
      ui.get("pick-fallback-btn").dispatchEvent({ type: "click" });
    } else if (entry === "security-error") {
      ui.window.showOpenFilePicker = async () => {
        nativeCalls += 1;
        const err = new Error("blocked on file://");
        err.name = "SecurityError";
        throw err;
      };
      ui.get("pick-primary-btn").dispatchEvent({ type: "click" });
    } else {
      assert.equal(entry, "no-native-picker", `${label}: known compat entry`);
      assert.equal(
        typeof ui.window.showOpenFilePicker,
        "undefined",
        `${label}: window must not define showOpenFilePicker`,
      );
      assert.equal(
        ui.get("pick-fallback-btn").hidden,
        true,
        `${label}: fallback button hidden without native picker`,
      );
      ui.get("pick-primary-btn").dispatchEvent({ type: "click" });
    }
    await waitFor(() => clicked.length === 1, `${label}: compat input clicked via ${entry}`);
    await new Promise((resolve) => setTimeout(resolve, 10));
    assert.equal(clicked.length, 1, `${label}: exactly one compat input click for ${entry}`);
    assert.equal(
      ui.getClickedFileInputs().length,
      beforeClicks + 1,
      `${label}: unified file-input click observer count +1`,
    );
    if (entry === "fallback-button") {
      assert.equal(nativeCalls, 0, `${label}: fallback button calls showOpenFilePicker 0 times`);
    } else if (entry === "security-error") {
      assert.equal(nativeCalls, 1, `${label}: native picker called once before SecurityError fallback`);
    }
    assertIsolatedCompatInput(ui, clicked[0], `${label}: ${entry}`);
    return clicked[0];
  } finally {
    stopObserving();
  }
}

async function saveR9Output(ui, anchor, { name, bytesText, sha, label }) {
  anchor.clicks = 0;
  ui.setOutputName(name);
  assert.equal(await ui.save(), "success", `${label}: save succeeds`);
  assert.equal(anchor.clicks, 1, `${label}: exactly one download initiated`);
  const panels = ui.readPanels();
  assert.equal(panels.success.outputBytes, bytesText, `${label}: exact output bytes`);
  assert.equal(panels.success.shaValue, sha, `${label}: exact output SHA-256`);
}

async function runR9_01Scenarios(ui, { lang, entry, dir, stats, labelPrefix, files }) {
  const anchor = installAnchorClickCounter(ui);
  const { fileA, fileB, fileC, invalidFile } = files;
  const bytes3 = lang === "zh-CN" ? "3 字节" : "3 bytes";
  const bytes31 = lang === "zh-CN" ? "31 字节" : "31 bytes";

  // 1: stale compat input returning B (valid) or invalid file after C was dropped must be
  // silently discarded; C stays ready and saves exactly 31 B.
  {
    const label = `${labelPrefix}-stale-after-drop-${entry}-${lang}`;
    assert.equal(await ui.selectViaInput(fileA), "ready", `${label}: A ready`);
    const compatInputB = await launchR9CompatEntry(ui, entry, `${label}: launch compat B`);
    ui.get("dropzone").dispatchEvent({
      type: "drop",
      dataTransfer: { files: [fileC], items: [] },
    });
    await waitFor(
      () =>
        ui.readPanels().phase === "ready" &&
        ui.get("meta-filename").textContent === "thirtyone.bin.mp4",
      `${label}: C ready after drop`,
    );
    compatInputB.files = [fileB];
    compatInputB.dispatchEvent({ type: "change", target: compatInputB });
    await new Promise((resolve) => setTimeout(resolve, 25));
    assert.equal(ui.readPanels().phase, "ready", `${label}: C remains ready after stale B change`);
    assert.equal(
      ui.get("meta-filename").textContent,
      "thirtyone.bin.mp4",
      `${label}: C must not be overwritten by stale B`,
    );
    assert.equal(ui.get("error-panel").hidden, true, `${label}: no READ_ERROR for stale B`);
    assert.equal(ui.get("save-btn").disabled, false, `${label}: C remains saveable`);
    compatInputB.files = [invalidFile];
    compatInputB.dispatchEvent({ type: "change", target: compatInputB });
    await new Promise((resolve) => setTimeout(resolve, 25));
    assert.equal(ui.readPanels().phase, "ready", `${label}: C remains ready after invalid change`);
    assert.equal(
      ui.get("meta-filename").textContent,
      "thirtyone.bin.mp4",
      `${label}: C must not be overwritten by invalid stale file`,
    );
    assert.equal(ui.get("save-btn").disabled, false, `${label}: C remains saveable after invalid`);
    await saveR9Output(ui, anchor, {
      name: `r9-01-drop-${entry}-${lang}.bin`,
      bytesText: bytes31,
      sha: THIRTYONE_MP4_SOURCE_SHA256,
      label,
    });
    assertNoDangerousFsaCalls({ dir, stats }, label);
    assert.equal(dir.getEntryCount(), 0, label);
  }

  // 2: a newer handle-less drop failure enters READ_ERROR; a late stale compat B must not
  // clear the error, enable save, or trigger any download.
  {
    const label = `${labelPrefix}-read-error-late-b-${entry}-${lang}`;
    assert.equal(await ui.selectViaInput(fileA), "ready", `${label}: A ready`);
    const compatInputB = await launchR9CompatEntry(ui, entry, `${label}: launch compat B`);
    ui.get("dropzone").dispatchEvent({
      type: "drop",
      dataTransfer: {
        files: [],
        items: [
          {
            kind: "file",
            getAsFile() {
              return null;
            },
          },
        ],
      },
    });
    await waitForUiPhase(ui, "error", `${label}: newer drop failure READ_ERROR`);
    assertR7GetFileReadErrorPanel(ui, lang, label);
    compatInputB.files = [fileB];
    compatInputB.dispatchEvent({ type: "change", target: compatInputB });
    await new Promise((resolve) => setTimeout(resolve, 25));
    assertR7GetFileReadErrorPanel(ui, lang, `${label}: after late B`);
    assert.notEqual(
      ui.get("meta-filename").textContent,
      "four.bin.mov",
      `${label}: late B must not restore filename`,
    );
    assert.equal(ui.get("save-btn").disabled, true, `${label}: save stays disabled`);
    anchor.clicks = 0;
    ui.get("save-btn").dispatchEvent({ type: "click" });
    await new Promise((resolve) => setTimeout(resolve, 20));
    assert.equal(anchor.clicks, 0, `${label}: zero downloads from READ_ERROR`);
    assert.equal(ui.readPanels().phase, "error", `${label}: stays READ_ERROR`);
    assertNoDangerousFsaCalls({ dir, stats }, label);
    assert.equal(dir.getEntryCount(), 0, label);
  }

  // 3: two overlapping compat launches must allocate independent inputs; stale compat1
  // returning B is discarded while compat2 loads C normally.
  {
    const label = `${labelPrefix}-overlapping-compat-${entry}-${lang}`;
    assert.equal(await ui.selectViaInput(fileA), "ready", `${label}: A ready`);
    const compatInput1 = await launchR9CompatEntry(ui, entry, `${label}: launch compat 1`);
    const compatInput2 = await launchR9CompatEntry(ui, entry, `${label}: launch compat 2`);
    assert.notEqual(compatInput1, compatInput2, `${label}: each compat launch allocates a new input`);
    compatInput1.files = [fileB];
    compatInput1.dispatchEvent({ type: "change", target: compatInput1 });
    await new Promise((resolve) => setTimeout(resolve, 25));
    assert.equal(ui.readPanels().phase, "ready", `${label}: A remains ready after stale compat1`);
    assert.equal(ui.get("meta-filename").textContent, "three.bin.jpg", `${label}: A retained`);
    assert.equal(ui.get("error-panel").hidden, true, `${label}: no READ_ERROR from stale compat1`);
    assert.equal(ui.get("save-btn").disabled, false, `${label}: A remains saveable`);
    compatInput2.files = [fileC];
    compatInput2.dispatchEvent({ type: "change", target: compatInput2 });
    await waitFor(
      () =>
        ui.readPanels().phase === "ready" &&
        ui.get("meta-filename").textContent === "thirtyone.bin.mp4",
      `${label}: compat2 loads C`,
    );
    assert.equal(ui.get("save-btn").disabled, false, `${label}: C saveable`);
    await saveR9Output(ui, anchor, {
      name: `r9-01-overlap-${entry}-${lang}.bin`,
      bytesText: bytes31,
      sha: THIRTYONE_MP4_SOURCE_SHA256,
      label,
    });
    assertNoDangerousFsaCalls({ dir, stats }, label);
    assert.equal(dir.getEntryCount(), 0, label);
  }

  // 4: compat cancel and no-file change both keep loaded A ready and saveable at 3 B.
  {
    const label = `${labelPrefix}-cancel-no-file-${entry}-${lang}`;
    assert.equal(await ui.selectViaInput(fileA), "ready", `${label}: A ready`);
    const cancelInput = await launchR9CompatEntry(ui, entry, `${label}: launch cancel compat`);
    cancelInput.dispatchEvent({ type: "cancel", target: cancelInput });
    await new Promise((resolve) => setTimeout(resolve, 20));
    assert.equal(cancelInput.parentNode, null, `${label}: cancel detaches compat input`);
    assert.equal(ui.readPanels().phase, "ready", `${label}: cancel keeps A ready`);
    assert.equal(ui.get("meta-filename").textContent, "three.bin.jpg", `${label}: A retained after cancel`);
    assert.equal(ui.get("save-btn").disabled, false, `${label}: A saveable after cancel`);
    await saveR9Output(ui, anchor, {
      name: `r9-01-cancel-${entry}-${lang}.bin`,
      bytesText: bytes3,
      sha: THREE_JPG_SOURCE_SHA256,
      label: `${label}: cancel`,
    });
    assertNoDangerousFsaCalls({ dir, stats }, label);
    assert.equal(dir.getEntryCount(), 0, label);

    assert.equal(await ui.selectViaInput(fileA), "ready", `${label}: A ready before empty change`);
    const emptyInput = await launchR9CompatEntry(ui, entry, `${label}: launch empty compat`);
    emptyInput.files = [];
    emptyInput.dispatchEvent({ type: "change", target: emptyInput });
    await new Promise((resolve) => setTimeout(resolve, 20));
    assert.equal(emptyInput.parentNode, null, `${label}: empty change detaches compat input`);
    assert.equal(ui.readPanels().phase, "ready", `${label}: no-file keeps A ready`);
    assert.equal(ui.get("meta-filename").textContent, "three.bin.jpg", `${label}: A retained after no-file`);
    assert.equal(ui.get("save-btn").disabled, false, `${label}: A saveable after no-file`);
    await saveR9Output(ui, anchor, {
      name: `r9-01-nofile-${entry}-${lang}.bin`,
      bytesText: bytes3,
      sha: THREE_JPG_SOURCE_SHA256,
      label: `${label}: no-file`,
    });
    assertNoDangerousFsaCalls({ dir, stats }, label);
    assert.equal(dir.getEntryCount(), 0, label);
  }
}

test("SAVE-02-R9-01: isolated per-launch compat inputs silently discard stale/overlapping changes and preserve newer source state in zh-CN, en, and delivered offline HTML", async () => {
  const three = loadThreeJpgFixture();
  const four = loadFourMovFixture();
  const thirty = loadThirtyOneMp4Fixture();
  const threeBytes = Uint8Array.from(three.disguised);
  const fourBytes = Uint8Array.from(four.disguised);
  const thirtyBytes = Uint8Array.from(thirty.disguised);
  const makeFiles = () => ({
    fileA: new File([threeBytes], "three.bin.jpg", { type: "application/octet-stream" }),
    fileB: new File([fourBytes], "four.bin.mov", { type: "application/octet-stream" }),
    fileC: new File([thirtyBytes], "thirtyone.bin.mp4", { type: "application/octet-stream" }),
    invalidFile: new File([new Uint8Array([0, 1, 2, 3, 4])], "invalid.bin", {
      type: "application/octet-stream",
    }),
  });
  const offlineHtml = loadR9OfflineHtml();
  const targets = [
    ["source", null],
    ["offline-html", offlineHtml],
  ];
  for (const [sourceName, html] of targets) {
    for (const lang of R9_SOURCE_LANGS) {
      for (const entry of R9_COMPAT_ENTRIES) {
        const dir = createMockDirectory();
        const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
        await withR9MountedUi(
          {
            lang,
            uiEnv,
            offlineHtml: html,
            supportsOpenPicker: entry !== "no-native-picker",
          },
          async (ui) => {
            await runR9_01Scenarios(ui, {
              lang,
              entry,
              dir,
              stats: uiStats,
              labelPrefix: `save-02-r9-01-${sourceName}`,
              files: makeFiles(),
            });
          },
        );
      }
    }
  }
});

function assertDropzoneHasNoFileInputsInMarkup(markup, label) {
  const html = String(markup);
  const openRegex = /<div\b[^>]*\bid=["']dropzone["'][^>]*>/gi;
  let match;
  let dropzoneCount = 0;
  while ((match = openRegex.exec(html)) !== null) {
    dropzoneCount += 1;
    const tagRegex = /<\/?div\b[^>]*>/gi;
    tagRegex.lastIndex = openRegex.lastIndex;
    let depth = 1;
    let innerEnd = html.length;
    let tagMatch;
    while ((tagMatch = tagRegex.exec(html)) !== null) {
      if (/^<\//.test(tagMatch[0])) {
        depth -= 1;
        if (depth === 0) {
          innerEnd = tagMatch.index;
          break;
        }
      } else {
        depth += 1;
      }
    }
    assert.ok(innerEnd < html.length, `${label}: dropzone #${dropzoneCount} closing div found`);
    const dropzoneMarkup = html.slice(match.index, innerEnd);
    assert.equal(
      /id=["'](?:file-input|file-input-host)["']/.test(dropzoneMarkup),
      false,
      `${label}: dropzone #${dropzoneCount} must not contain #file-input or #file-input-host`,
    );
  }
  assert.ok(dropzoneCount >= 1, `${label}: at least one #dropzone occurrence`);
  const ids = Array.from(html.matchAll(/id=["'](file-input|file-input-host)["']/g)).map(
    (item) => item[1],
  );
  assert.ok(ids.includes("file-input"), `${label}: markup contains #file-input outside dropzone`);
  assert.ok(
    ids.includes("file-input-host"),
    `${label}: markup contains #file-input-host outside dropzone`,
  );
  return dropzoneCount;
}

function assertR9FileInputDomHierarchy(ui, label) {
  const dropzone = ui.get("dropzone");
  const fileInput = ui.get("file-input");
  const host = ui.get("file-input-host");
  const pickerPanel = ui.get("picker-panel");
  assert.equal(dropzone.contains(ui.get("pick-primary-btn")), true, `${label}: nested contains`);
  assert.equal(
    ui.get("pick-primary-btn").closest("#dropzone"),
    dropzone,
    `${label}: nested closest resolves dropzone`,
  );
  assert.equal(dropzone.contains(fileInput), false, `${label}: #file-input outside #dropzone`);
  assert.equal(dropzone.contains(host), false, `${label}: #file-input-host outside #dropzone`);
  assert.equal(fileInput.closest("#dropzone"), null, `${label}: #file-input closest dropzone null`);
  assert.equal(host.closest("#dropzone"), null, `${label}: #file-input-host closest dropzone null`);
  assert.equal(fileInput.parentNode, pickerPanel, `${label}: #file-input sibling of dropzone`);
  assert.equal(host.parentNode, pickerPanel, `${label}: #file-input-host sibling of dropzone`);
  assert.equal(fileInput.type, "file", `${label}: static #file-input type=file`);
}

async function runR9_02Behavior(ui, { lang, labelPrefix, threeBytes }) {
  const anchor = installAnchorClickCounter(ui);
  const fileA = new File([threeBytes], "three.bin.jpg", { type: "application/octet-stream" });

  // A: fallback button under real bubbling must not call native picker; exactly one compat input click.
  {
    const label = `${labelPrefix}-fallback-no-native-${lang}`;
    let nativeCalls = 0;
    ui.window.showOpenFilePicker = async () => {
      nativeCalls += 1;
      const err = new Error("The user aborted a request.");
      err.name = "AbortError";
      throw err;
    };
    const clicksBefore = ui.getFileInputClickCount();
    const captured = [];
    const stopObserving = ui.onFileInputClick((element) => captured.push(element));
    try {
      ui.get("pick-fallback-btn").dispatchEvent({ type: "click" });
      await waitFor(() => captured.length === 1, `${label}: compat input click`);
      await new Promise((resolve) => setTimeout(resolve, 20));
      assert.equal(nativeCalls, 0, `${label}: showOpenFilePicker called strictly 0 times`);
      assert.equal(captured.length, 1, `${label}: compat input clicked exactly 1 time`);
      assert.equal(
        ui.getFileInputClickCount(),
        clicksBefore + 1,
        `${label}: unified compat click count +1`,
      );
      assertIsolatedCompatInput(ui, captured[0], label);
      captured[0].dispatchEvent({ type: "cancel", target: captured[0] });
    } finally {
      stopObserving();
    }
  }

  // B: primary button with persistent SecurityError under bubbling must call native once
  // and compat once, with no repeated loop.
  {
    const label = `${labelPrefix}-primary-security-error-${lang}`;
    let nativeCalls = 0;
    ui.window.showOpenFilePicker = async () => {
      nativeCalls += 1;
      const err = new Error("blocked on file://");
      err.name = "SecurityError";
      throw err;
    };
    const clicksBefore = ui.getFileInputClickCount();
    const captured = [];
    const stopObserving = ui.onFileInputClick((element) => captured.push(element));
    try {
      ui.get("pick-primary-btn").dispatchEvent({ type: "click" });
      await waitFor(
        () => nativeCalls === 1 && captured.length === 1,
        `${label}: SecurityError compat fallback`,
      );
      await new Promise((resolve) => setTimeout(resolve, 30));
      assert.equal(nativeCalls, 1, `${label}: native picker called strictly 1 time`);
      assert.equal(captured.length, 1, `${label}: compat input clicked strictly 1 time`);
      assert.equal(
        ui.getFileInputClickCount(),
        clicksBefore + 1,
        `${label}: unified compat click count strictly +1`,
      );
      assertIsolatedCompatInput(ui, captured[0], label);
      captured[0].dispatchEvent({ type: "cancel", target: captured[0] });
    } finally {
      stopObserving();
    }
  }

  // D: blank dropzone and text/text-node targets each launch exactly one native picker.
  {
    const label = `${labelPrefix}-dropzone-click-${lang}`;
    let nativeCalls = 0;
    ui.window.showOpenFilePicker = async () => {
      nativeCalls += 1;
      const err = new Error("The user aborted a request.");
      err.name = "AbortError";
      throw err;
    };
    const fileClicksBefore = ui.getFileInputClickCount();
    ui.get("dropzone").dispatchEvent({ type: "click", target: ui.get("dropzone") });
    await waitFor(() => nativeCalls === 1, `${label}: blank dropzone click`);
    ui.get("drop-sub").dispatchEvent({ type: "click", target: ui.get("drop-sub") });
    await waitFor(() => nativeCalls === 2, `${label}: text element click`);
    const textNode = ui.doc.createTextNode("dropzone text node");
    ui.get("drop-sub").appendChild(textNode);
    assert.equal(ui.get("dropzone").contains(textNode), true, `${label}: text node inside dropzone`);
    textNode.dispatchEvent({ type: "click", target: textNode });
    await waitFor(() => nativeCalls === 3, `${label}: text node click`);
    await new Promise((resolve) => setTimeout(resolve, 25));
    assert.equal(nativeCalls, 3, `${label}: blank/text/text-node each call native picker once`);
    assert.equal(
      ui.getFileInputClickCount(),
      fileClicksBefore,
      `${label}: dropzone clicks never trigger compat file input`,
    );
  }

  // C: cancelling compat picker does not re-trigger native picker, retains A and saves 3 B.
  {
    const label = `${labelPrefix}-compat-cancel-keeps-a-${lang}`;
    assert.equal(await ui.selectViaInput(fileA), "ready", `${label}: A ready`);
    let nativeCalls = 0;
    ui.window.showOpenFilePicker = async () => {
      nativeCalls += 1;
      const err = new Error("blocked on file://");
      err.name = "SecurityError";
      throw err;
    };
    const clicksBefore = ui.getFileInputClickCount();
    const captured = [];
    const stopObserving = ui.onFileInputClick((element) => captured.push(element));
    let compatInput;
    try {
      ui.get("pick-primary-btn").dispatchEvent({ type: "click" });
      await waitFor(
        () => nativeCalls === 1 && captured.length === 1,
        `${label}: compat launch`,
      );
      compatInput = captured[0];
      assertIsolatedCompatInput(ui, compatInput, label);
    } finally {
      stopObserving();
    }
    compatInput.dispatchEvent({ type: "cancel", target: compatInput });
    await new Promise((resolve) => setTimeout(resolve, 25));
    assert.equal(nativeCalls, 1, `${label}: compat cancel does not re-trigger native picker`);
    assert.equal(
      ui.getFileInputClickCount(),
      clicksBefore + 1,
      `${label}: compat cancel adds no extra file-input clicks`,
    );
    assert.equal(compatInput.parentNode, null, `${label}: cancelling detaches compat input`);
    const panels = ui.readPanels();
    assert.equal(panels.lang, lang, `${label}: language`);
    assert.equal(panels.phase, "ready", `${label}: A remains ready`);
    assert.equal(ui.get("meta-filename").textContent, "three.bin.jpg", `${label}: A retained`);
    assert.equal(ui.get("save-btn").disabled, false, `${label}: A saveable`);
    await saveR9Output(ui, anchor, {
      name: `r9-02-cancel-${lang}.bin`,
      bytesText: lang === "zh-CN" ? "3 字节" : "3 bytes",
      sha: THREE_JPG_SOURCE_SHA256,
      label,
    });
  }
}

test("SAVE-02-R9-02: #file-input/#file-input-host live outside #dropzone and real bubbling prevents native/compat picker loops in zh-CN, en, and delivered offline HTML", async () => {
  const offlineHtml = loadR9OfflineHtml();
  for (const lang of R9_SOURCE_LANGS) {
    assert.equal(
      assertDropzoneHasNoFileInputsInMarkup(
        renderAppShell(lang),
        `save-02-r9-02-template-${lang}`,
      ),
      1,
      `save-02-r9-02-template-${lang}: template has one dropzone`,
    );
  }
  assert.equal(
    assertDropzoneHasNoFileInputsInMarkup(offlineHtml, "save-02-r9-02-offline-html"),
    2,
    "save-02-r9-02-offline-html: static shell and bundled template both place inputs outside dropzone",
  );
  const three = loadThreeJpgFixture();
  const threeBytes = Uint8Array.from(three.disguised);
  const targets = [
    ["source", null],
    ["offline-html", offlineHtml],
  ];
  for (const [sourceName, html] of targets) {
    for (const lang of R9_SOURCE_LANGS) {
      const dir = createMockDirectory();
      const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
      await withR9MountedUi({ lang, uiEnv, offlineHtml: html }, async (ui) => {
        const label = `save-02-r9-02-${sourceName}-${lang}`;
        assertR9FileInputDomHierarchy(ui, label);
        await runR9_02Behavior(ui, { lang, labelPrefix: label, threeBytes });
        assertNoDangerousFsaCalls({ dir, stats: uiStats }, label);
        assert.equal(dir.getEntryCount(), 0, label);
      });
    }
  }
});

test("SAVE-02-R10-01: dropzone keydown ignores bubbled Enter/Space from child buttons while preserving dropzone keyboard activation (zh-CN, en, and delivered offline HTML)", async () => {
  // R10-02 regression guard: under the old R9 logic, #dropzone's keydown handler did not
  // check ev.target === els.dropzone, so a bubbled Enter/Space keydown from
  // #pick-fallback-btn or #pick-primary-btn called ev.preventDefault() and
  // triggerPrimaryFilePick(). These bubbled-keydown assertions (defaultPrevented === false
  // and showOpenFilePicker calls === 0) therefore fail deterministically against pre-R10
  // code and pass only with the R10 target guard.
  const three = loadThreeJpgFixture();
  const four = loadFourMovFixture();
  const threeBytes = Uint8Array.from(three.disguised);
  const fourBytes = Uint8Array.from(four.disguised);
  const offlineHtml = loadR9OfflineHtml();
  const targets = [
    ["source", null],
    ["offline-html", offlineHtml],
  ];
  const keys = ["Enter", " "];

  for (const [sourceName, html] of targets) {
    for (const lang of R9_SOURCE_LANGS) {
      for (const key of keys) {
        const keyName = key === " " ? "space" : "enter";
        const label = `save-02-r10-01-${sourceName}-${lang}-${keyName}`;
        const dir = createMockDirectory();
        const { env: uiEnv, stats: uiStats } = createDirectorySaveEnv({ dir });
        await withR9MountedUi({ lang, uiEnv, offlineHtml: html }, async (ui) => {
          const anchor = installAnchorClickCounter(ui);
          const fileA = new File([threeBytes], "three.bin.jpg", {
            type: "application/octet-stream",
          });
          const fileB = new File([fourBytes], "four.bin.mov", {
            type: "application/octet-stream",
          });
          const handleB = {
            kind: "file",
            name: "four.bin.mov",
            async getFile() {
              return fileB;
            },
          };

          // 2: bubbled keydown from #pick-primary-btn must neither prevent default nor
          // launch the native picker (which is preset to yield B to expose call/overwrite).
          {
            const primaryLabel = `${label}-primary-bubbled`;
            let primaryNativeCalls = 0;
            ui.window.showOpenFilePicker = async () => {
              primaryNativeCalls += 1;
              return [handleB];
            };
            const pickPrimaryBtn = ui.get("pick-primary-btn");
            const ev = {
              type: "keydown",
              key,
              target: pickPrimaryBtn,
              defaultPrevented: false,
            };
            pickPrimaryBtn.dispatchEvent(ev);
            assert.equal(
              ev.defaultPrevented,
              false,
              `${primaryLabel}: defaultPrevented must be false`,
            );
            assert.equal(
              primaryNativeCalls,
              0,
              `${primaryLabel}: bubbled keydown must not call showOpenFilePicker`,
            );
            await new Promise((resolve) => setTimeout(resolve, 20));
            assert.equal(
              primaryNativeCalls,
              0,
              `${primaryLabel}: no deferred or repeated showOpenFilePicker call`,
            );
          }

          // 1: bubbled keydown from #pick-fallback-btn must not prevent default or launch
          // the native picker; native keyboard button activation opens exactly one isolated
          // compat <input>, and already-loaded A is not overwritten by preset B.
          let fallbackNativeCalls = 0;
          ui.window.showOpenFilePicker = async () => {
            fallbackNativeCalls += 1;
            return [handleB];
          };
          assert.equal(await ui.selectViaInput(fileA), "ready", `${label}: A ready`);
          const clicksBeforeFallback = ui.getFileInputClickCount();
          const captured = [];
          const stopObserving = ui.onFileInputClick((element) => captured.push(element));
          try {
            const pickFallbackBtn = ui.get("pick-fallback-btn");
            const ev = {
              type: "keydown",
              key,
              target: pickFallbackBtn,
              defaultPrevented: false,
            };
            pickFallbackBtn.dispatchEvent(ev);
            assert.equal(
              ev.defaultPrevented,
              false,
              `${label}: fallback bubbled keydown defaultPrevented must be false`,
            );
            await new Promise((resolve) => setTimeout(resolve, 20));
            assert.equal(
              fallbackNativeCalls,
              0,
              `${label}: fallback bubbled keydown calls showOpenFilePicker 0 times`,
            );
            assert.equal(
              captured.length,
              0,
              `${label}: fallback bubbled keydown does not click compat input`,
            );

            // Simulate the native button keyboard activation (Enter/Space -> click).
            pickFallbackBtn.dispatchEvent({ type: "click" });
            await waitFor(
              () => captured.length === 1,
              `${label}: fallback activation clicks compat input`,
            );
            await new Promise((resolve) => setTimeout(resolve, 20));
            assert.equal(
              fallbackNativeCalls,
              0,
              `${label}: fallback activation calls showOpenFilePicker 0 times`,
            );
            assert.equal(
              captured.length,
              1,
              `${label}: compat <input> clicked strictly 1 time`,
            );
            assert.equal(
              ui.getFileInputClickCount(),
              clicksBeforeFallback + 1,
              `${label}: unified compat input click count strictly +1`,
            );
            assertIsolatedCompatInput(ui, captured[0], `${label}: fallback compat input`);
            captured[0].dispatchEvent({ type: "cancel", target: captured[0] });
            await new Promise((resolve) => setTimeout(resolve, 20));
            assert.equal(captured[0].parentNode, null, `${label}: compat input detached`);
            assert.equal(ui.readPanels().phase, "ready", `${label}: A remains ready`);
            assert.equal(
              ui.get("meta-filename").textContent,
              "three.bin.jpg",
              `${label}: preset B must not overwrite A`,
            );
            assert.equal(ui.get("save-btn").disabled, false, `${label}: A remains saveable`);
          } finally {
            stopObserving();
          }

          // 3: keydown on #dropzone itself still prevents default and launches the native
          // picker exactly once.
          {
            let dropzoneNativeCalls = 0;
            ui.window.showOpenFilePicker = async () => {
              dropzoneNativeCalls += 1;
              const err = new Error("The user aborted a request.");
              err.name = "AbortError";
              throw err;
            };
            const dropzone = ui.get("dropzone");
            const ev = {
              type: "keydown",
              key,
              target: dropzone,
              defaultPrevented: false,
            };
            dropzone.dispatchEvent(ev);
            assert.equal(ev.target, dropzone, `${label}: keydown target is dropzone itself`);
            assert.equal(
              ev.defaultPrevented,
              true,
              `${label}: dropzone keydown defaultPrevented must be true`,
            );
            await waitFor(
              () => dropzoneNativeCalls === 1,
              `${label}: dropzone keydown launches native picker`,
            );
            await new Promise((resolve) => setTimeout(resolve, 20));
            assert.equal(
              dropzoneNativeCalls,
              1,
              `${label}: dropzone keydown calls showOpenFilePicker strictly 1 time`,
            );
          }

          // A is still loaded and saves exactly 3 B despite preset B.
          assert.equal(ui.readPanels().phase, "ready", `${label}: A still ready before save`);
          assert.equal(
            ui.get("meta-filename").textContent,
            "three.bin.jpg",
            `${label}: A still retained before save`,
          );
          await saveR9Output(ui, anchor, {
            name: `r10-01-${sourceName}-${keyName}-${lang}.bin`,
            bytesText: lang === "zh-CN" ? "3 字节" : "3 bytes",
            sha: THREE_JPG_SOURCE_SHA256,
            label: `${label}: save retained A`,
          });
          assertNoDangerousFsaCalls({ dir, stats: uiStats }, label);
          assert.equal(dir.getEntryCount(), 0, `${label}: no filesystem entries created`);
        });
      }
    }
  }
});
