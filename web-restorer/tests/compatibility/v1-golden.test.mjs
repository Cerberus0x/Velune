import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";

import { BLOCK_SIZE_BYTES } from "../../src/core/constants.js";
import {
  createBlobSource,
  inspectLegacyV1,
  revealOneLayer,
} from "../../src/core/v1.js";

function directoryFromUrl(url) {
  const pathname = decodeURIComponent(new URL(url).pathname);
  const normalized =
    process.platform === "win32" && /^\/[A-Za-z]:\//.test(pathname)
      ? pathname.slice(1)
      : pathname;
  return path.dirname(normalized);
}

const MODULE_DIR = directoryFromUrl(import.meta.url);
const REPO_ROOT = path.resolve(MODULE_DIR, "../../..");
const GOLDEN_ROOT = path.join(
  REPO_ROOT,
  "android/app/src/test/resources/golden/windows-v1.4.2",
);
const MANIFEST = JSON.parse(
  fs.readFileSync(path.join(GOLDEN_ROOT, "manifest.json"), "utf8"),
);

function sha256Hex(data) {
  return createHash("sha256").update(data).digest("hex");
}

/**
 * Independent random-access source backed by a Node file descriptor.
 * Mirrors the externally provided FD source contract (size/name/readRange).
 */
function createFdSource(filePath, name) {
  const fd = fs.openSync(filePath, "r");
  let size;
  try {
    size = fs.fstatSync(fd).size;
  } catch (error) {
    fs.closeSync(fd);
    throw error;
  }
  const reads = [];

  const source = {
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
        throw new RangeError(
          `FD source read out of bounds: offset=${offset} length=${length} size=${size}`,
        );
      }
      reads.push({ offset, length });
      if (length === 0) {
        return new Uint8Array(0);
      }
      const buffer = Buffer.alloc(length);
      let filled = 0;
      while (filled < length) {
        const n = fs.readSync(fd, buffer, filled, length - filled, offset + filled);
        if (n <= 0) {
          throw new Error(
            `Unexpected EOF while reading ${length} bytes at offset ${offset}`,
          );
        }
        filled += n;
      }
      return new Uint8Array(buffer);
    },
  };

  return {
    source,
    reads,
    close() {
      fs.closeSync(fd);
    },
  };
}

/**
 * count around createBlobSource so custom-mask inspections can prove they only
 * read the 4-byte trailer.
 */
function createCountedBlobSource(bytes, name) {
  const blob = new Blob([bytes], { type: "application/octet-stream" });
  Object.defineProperty(blob, "name", {
    value: name,
    configurable: true,
    enumerable: false,
  });
  const base = createBlobSource(blob);
  const reads = [];

  const source = {
    size: base.size,
    name: base.name,
    async readRange(offset, length) {
      const chunk = await base.readRange(offset, length);
      reads.push({ offset, length });
      return chunk;
    },
  };

  return { source, reads };
}

async function revealAll(source, inspection, options = undefined) {
  const chunks = [];
  const sink = {
    write(chunk) {
      chunks.push(new Uint8Array(chunk));
    },
  };
  const result = await revealOneLayer(source, inspection, sink, options);
  const bytes = Buffer.concat(chunks);
  return { chunks, result, bytes };
}

const MODE_TO_MASK = Object.freeze({
  JPG: "JPG",
  MOV: "MOV",
  MP4: "MP4",
  EXE: "EXE",
  ONE_KEY: "ONE_KEY",
  CUSTOM: null,
  NESTED_JPG_THEN_EXE: "EXE",
});

function expectedLayoutFor(c) {
  const maskLength = c.mask ? c.mask.length : c.golden.maskLength;
  const originalLength = c.golden.size - maskLength - 4;
  const savedHeadLength = Math.min(originalLength, maskLength);
  const tailStart = Math.max(originalLength, maskLength);
  const recognizedMask = MODE_TO_MASK[c.mode];
  if (recognizedMask === undefined) {
    throw new Error(`Unhandled golden mode ${c.mode}`);
  }
  return {
    fileSize: c.golden.size,
    maskLength,
    originalLength,
    savedHeadLength,
    tailStart,
    recognizedMask,
    confidence: recognizedMask === null ? "STRUCTURE_ONLY" : "KNOWN_MASK",
  };
}

function expectedSuggestedName(goldenRelativePath) {
  const base = path.basename(goldenRelativePath);
  const lastDot = base.lastIndexOf(".");
  return lastDot > 0 ? base.slice(0, lastDot) : `${base}.restored`;
}

function assertInspectionMatchesManifest(inspection, c, expected) {
  assert.equal(inspection.ok, true, `${c.id} inspection must succeed`);
  assert.equal(inspection.fileSize, expected.fileSize, `${c.id} fileSize`);
  assert.equal(inspection.maskLength, expected.maskLength, `${c.id} maskLength`);
  assert.equal(
    inspection.originalLength,
    expected.originalLength,
    `${c.id} originalLength`,
  );
  assert.equal(
    inspection.savedHeadLength,
    expected.savedHeadLength,
    `${c.id} savedHeadLength`,
  );
  assert.equal(inspection.tailStart, expected.tailStart, `${c.id} tailStart`);
  assert.equal(
    inspection.confidence,
    expected.confidence,
    `${c.id} confidence`,
  );
  assert.equal(
    inspection.recognizedMask,
    expected.recognizedMask,
    `${c.id} recognizedMask`,
  );
  assert.equal(
    inspection.suggestedOutputName,
    expectedSuggestedName(c.golden.path),
    `${c.id} suggestedOutputName`,
  );
}

function assertCustomMaskReadCount(c, reads) {
  assert.equal(
    reads.length,
    1,
    `${c.id} custom-mask inspect must issue exactly one readRange call`,
  );
  assert.deepEqual(
    reads[0],
    { offset: c.golden.size - 4, length: 4 },
    `${c.id} custom-mask inspect must read only the trailing 4 bytes`,
  );
}

function assertRevealedOutput(c, expectedBytes, expectedSha256, revealed) {
  assert.equal(
    revealed.result.bytesWritten,
    expectedBytes.length,
    `${c.id} reveal bytesWritten`,
  );
  assert.equal(
    revealed.bytes.length,
    expectedBytes.length,
    `${c.id} sink byte count`,
  );
  assert.equal(
    revealed.bytes.equals(expectedBytes),
    true,
    `${c.id} restored bytes must be byte-for-byte identical to golden source`,
  );
  const independentSha256 = sha256Hex(revealed.bytes);
  assert.equal(
    independentSha256,
    expectedSha256,
    `${c.id} restored SHA-256 computed with node:crypto must match manifest`,
  );
  assert.equal(
    revealed.result.outputSha256,
    independentSha256,
    `${c.id} reported outputSha256 cross-check`,
  );
}

test("windows-v1.4.2 manifest declares 10 cases and every fixture hash matches node:crypto", () => {
  assert.equal(MANIFEST.format, "apate-windows-v1.4.2-golden");
  assert.equal(MANIFEST.windowsVersion, "1.4.2");
  assert.equal(MANIFEST.cases.length, 10);

  for (const c of MANIFEST.cases) {
    const sourceBytes = fs.readFileSync(path.join(GOLDEN_ROOT, c.source.path));
    assert.equal(sourceBytes.length, c.source.size, `${c.id} source size`);
    assert.equal(
      sha256Hex(sourceBytes),
      c.source.sha256,
      `${c.id} source sha256`,
    );

    const goldenBytes = fs.readFileSync(path.join(GOLDEN_ROOT, c.golden.path));
    assert.equal(goldenBytes.length, c.golden.size, `${c.id} golden size`);
    assert.equal(
      sha256Hex(goldenBytes),
      c.golden.sha256,
      `${c.id} golden sha256`,
    );

    if (c.mask) {
      assert.equal(typeof c.mask.length, "number", `${c.id} mask length`);
      if (c.mask.path) {
        const maskBytes = fs.readFileSync(path.join(GOLDEN_ROOT, c.mask.path));
        assert.equal(maskBytes.length, c.mask.length, `${c.id} mask size`);
        assert.equal(sha256Hex(maskBytes), c.mask.sha256, `${c.id} mask sha256`);
      }
    }

    if (c.intermediate) {
      const intermediateBytes = fs.readFileSync(
        path.join(GOLDEN_ROOT, c.intermediate.path),
      );
      assert.equal(
        intermediateBytes.length,
        c.intermediate.size,
        `${c.id} intermediate size`,
      );
      assert.equal(
        sha256Hex(intermediateBytes),
        c.intermediate.sha256,
        `${c.id} intermediate sha256`,
      );
    }
  }

  for (const customMask of MANIFEST.customMasks) {
    const maskBytes = fs.readFileSync(path.join(GOLDEN_ROOT, customMask.path));
    assert.equal(maskBytes.length, customMask.size);
    assert.equal(sha256Hex(maskBytes), customMask.sha256);
  }
});

for (const c of MANIFEST.cases) {
  if (c.id === "10-nested") {
    continue;
  }

  test(`golden ${c.id}: FD random-access and createBlobSource inspect + single-layer reveal`, async () => {
    const goldenPath = path.join(GOLDEN_ROOT, c.golden.path);
    const sourcePath = path.join(GOLDEN_ROOT, c.source.path);
    const goldenBytes = fs.readFileSync(goldenPath);
    const sourceBytes = fs.readFileSync(sourcePath);

    assert.equal(sha256Hex(goldenBytes), c.golden.sha256);
    assert.equal(sha256Hex(sourceBytes), c.source.sha256);

    const expected = expectedLayoutFor(c);
    assert.equal(sourceBytes.length, expected.originalLength);

    const variants = [
      {
        label: "FD",
        open() {
          return createFdSource(goldenPath, path.basename(c.golden.path));
        },
        close(handle) {
          handle.close();
        },
      },
      {
        label: "Blob",
        open() {
          return createCountedBlobSource(
            goldenBytes,
            path.basename(c.golden.path),
          );
        },
        close() {},
      },
    ];

    for (const variant of variants) {
      const handle = variant.open();
      try {
        const source = handle.source;
        const inspection = await inspectLegacyV1(source);
        const inspectReads = handle.reads.slice();

        assertInspectionMatchesManifest(inspection, c, expected);

        if (c.mode === "CUSTOM") {
          assert.equal(inspection.confidence, "STRUCTURE_ONLY");
          assert.equal(inspection.recognizedMask, null);
          assertCustomMaskReadCount(c, inspectReads);
        }

        if (c.id === "01-empty-jpg") {
          assert.equal(inspection.originalLength, 0, "empty fixture N=0");
          assert.equal(inspection.confidence, "KNOWN_MASK");
          assert.equal(inspection.recognizedMask, "JPG");
        }
        if (
          c.id === "02-three-jpg" ||
          c.id === "04-thirtyone-mp4" ||
          c.id === "06-fourk-onekey" ||
          c.id === "09-custom-n-lt-m"
        ) {
          assert.ok(
            inspection.originalLength < inspection.maskLength,
            `${c.id} is a short-original N<M fixture`,
          );
          assert.equal(
            inspection.savedHeadLength,
            inspection.originalLength,
          );
          assert.equal(inspection.tailStart, inspection.maskLength);
        }
        if (c.id === "03-four-mov") {
          assert.equal(inspection.originalLength, 4);
          assert.equal(inspection.maskLength, 4);
          assert.equal(inspection.savedHeadLength, 4);
          assert.equal(inspection.tailStart, 4);
          assert.equal(inspection.recognizedMask, "MOV");
        }
        if (c.id === "05-one28-exe") {
          assert.equal(inspection.originalLength, 128);
          assert.equal(inspection.maskLength, 128);
          assert.equal(inspection.savedHeadLength, 128);
          assert.equal(inspection.tailStart, 128);
          assert.equal(inspection.recognizedMask, "EXE");
        }
        if (c.id === "07-large-onekey") {
          assert.equal(inspection.savedHeadLength, 1175741);
          assert.equal(inspection.maskLength, 1175741);
          assert.ok(
            inspection.savedHeadLength > BLOCK_SIZE_BYTES,
            "07-large-onekey saved head must span two 1 MiB blocks",
          );
        }

        const revealed = await revealAll(source, inspection);
        assertRevealedOutput(c, sourceBytes, c.source.sha256, revealed);

        if (c.id === "07-large-onekey") {
          assert.deepEqual(
            revealed.chunks.map((chunk) => chunk.length),
            [
              BLOCK_SIZE_BYTES,
              1175741 - BLOCK_SIZE_BYTES,
              inspection.originalLength - inspection.savedHeadLength,
            ],
            "07-large-onekey must restore in two reversed head blocks plus trailing payload block",
          );
        }
      } finally {
        variant.close(handle);
      }
    }
  });
}

test("golden 10-nested: strict single-step restore x2, never collapsing layers (FD + Blob)", async () => {
  const c = MANIFEST.cases.find((item) => item.id === "10-nested");
  assert.ok(c, "10-nested case must exist");

  const goldenPath = path.join(GOLDEN_ROOT, c.golden.path);
  const intermediatePath = path.join(GOLDEN_ROOT, c.intermediate.path);
  const innerSourcePath = path.join(GOLDEN_ROOT, c.source.path);

  const goldenBytes = fs.readFileSync(goldenPath);
  const intermediateBytes = fs.readFileSync(intermediatePath);
  const innerBytes = fs.readFileSync(innerSourcePath);

  assert.equal(sha256Hex(goldenBytes), c.golden.sha256);
  assert.equal(sha256Hex(intermediateBytes), c.intermediate.sha256);
  assert.equal(sha256Hex(innerBytes), c.source.sha256);
  assert.equal(goldenBytes.length, 4236);
  assert.equal(intermediateBytes.length, 4104);
  assert.equal(innerBytes.length, 4096);

  const firstLayerVariants = [
    {
      label: "FD",
      open() {
        return createFdSource(goldenPath, path.basename(c.golden.path));
      },
      close(handle) {
        handle.close();
      },
    },
    {
      label: "Blob",
      open() {
        return createCountedBlobSource(
          goldenBytes,
          path.basename(c.golden.path),
        );
      },
      close() {},
    },
  ];

  for (const variant of firstLayerVariants) {
    const handle = variant.open();
    try {
      const source = handle.source;

      const outerInspection = await inspectLegacyV1(source);
      assert.equal(outerInspection.ok, true);
      assert.equal(outerInspection.fileSize, 4236);
      assert.equal(outerInspection.maskLength, 128);
      assert.equal(outerInspection.originalLength, 4104);
      assert.equal(outerInspection.savedHeadLength, 128);
      assert.equal(outerInspection.tailStart, 4104);
      assert.equal(outerInspection.confidence, "KNOWN_MASK");
      assert.equal(outerInspection.recognizedMask, "EXE");

      const firstReveal = await revealAll(source, outerInspection);
      assert.equal(
        firstReveal.result.bytesWritten,
        4104,
        "first reveal must emit exactly the 4,104-byte intermediate layer",
      );
      assert.notEqual(
        firstReveal.result.bytesWritten,
        4096,
        "first reveal must NOT collapse both layers to 4,096 bytes",
      );
      assert.equal(firstReveal.bytes.length, 4104);
      assert.equal(firstReveal.bytes.equals(intermediateBytes), true);
      assert.equal(firstReveal.bytes.equals(innerBytes), false);
      assert.deepEqual(
        firstReveal.chunks.map((chunk) => chunk.length),
        [128, 4104 - 128],
      );
      const firstSha256 = sha256Hex(firstReveal.bytes);
      assert.equal(firstSha256, c.intermediate.sha256);
      assert.equal(firstReveal.result.outputSha256, firstSha256);

      // Independently restore the intermediate layer a second time via a fresh Blob source.
      const secondBlob = createCountedBlobSource(
        firstReveal.bytes,
        path.basename(c.intermediate.path),
      );
      const middleInspection = await inspectLegacyV1(secondBlob.source);
      assert.equal(middleInspection.ok, true);
      assert.equal(middleInspection.fileSize, 4104);
      assert.equal(middleInspection.maskLength, 4);
      assert.equal(middleInspection.originalLength, 4096);
      assert.equal(middleInspection.savedHeadLength, 4);
      assert.equal(middleInspection.tailStart, 4096);
      assert.equal(middleInspection.confidence, "KNOWN_MASK");
      assert.equal(middleInspection.recognizedMask, "JPG");

      const secondReveal = await revealAll(
        secondBlob.source,
        middleInspection,
      );
      assert.equal(secondReveal.result.bytesWritten, 4096);
      assert.equal(secondReveal.bytes.length, 4096);
      assert.equal(secondReveal.bytes.equals(innerBytes), true);
      assert.deepEqual(
        secondReveal.chunks.map((chunk) => chunk.length),
        [4, 4096 - 4],
      );
      const secondSha256 = sha256Hex(secondReveal.bytes);
      assert.equal(secondSha256, c.source.sha256);
      assert.equal(secondReveal.result.outputSha256, secondSha256);
    } finally {
      variant.close(handle);
    }
  }

  // Also verify the intermediate file through an independent FD source.
  const fdHandle = createFdSource(
    intermediatePath,
    path.basename(c.intermediate.path),
  );
  try {
    const middleInspection = await inspectLegacyV1(fdHandle.source);
    assert.equal(middleInspection.ok, true);
    assert.equal(middleInspection.originalLength, 4096);
    assert.equal(middleInspection.maskLength, 4);
    assert.equal(middleInspection.confidence, "KNOWN_MASK");
    assert.equal(middleInspection.recognizedMask, "JPG");

    const secondReveal = await revealAll(fdHandle.source, middleInspection);
    assert.equal(secondReveal.result.bytesWritten, 4096);
    assert.equal(secondReveal.bytes.equals(innerBytes), true);
    assert.equal(sha256Hex(secondReveal.bytes), c.source.sha256);
  } finally {
    fdHandle.close();
  }
});

test("all 10 original plain input files return ok:false from inspectLegacyV1 (FD + Blob)", async () => {
  assert.equal(MANIFEST.cases.length, 10);

  for (const c of MANIFEST.cases) {
    const sourcePath = path.join(GOLDEN_ROOT, c.source.path);
    const bytes = fs.readFileSync(sourcePath);
    assert.equal(bytes.length, c.source.size);
    assert.equal(sha256Hex(bytes), c.source.sha256);

    // FD source path
    const fdHandle = createFdSource(sourcePath, path.basename(c.source.path));
    try {
      const res = await inspectLegacyV1(fdHandle.source);
      assert.equal(
        res.ok,
        false,
        `${c.id} original plain input must not be reported as valid V1 (FD)`,
      );
      assert.equal(typeof res.code, "string");
      assert.ok(res.code.length > 0);
    } finally {
      fdHandle.close();
    }

    // Blob source path
    const blob = createCountedBlobSource(
      bytes,
      path.basename(c.source.path),
    );
    const resBlob = await inspectLegacyV1(blob.source);
    assert.equal(
      resBlob.ok,
      false,
      `${c.id} original plain input must not be reported as valid V1 (Blob)`,
    );
    assert.equal(typeof resBlob.code, "string");
    assert.ok(resBlob.code.length > 0);
  }
});
