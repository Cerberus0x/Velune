import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";
import { MESSAGES, t } from "../../src/ui/i18n.js";
import {
  FORBIDDEN_PATTERNS,
  assertI18nKeysPresent,
  assertNoForbiddenPatterns,
  collectRequiredI18nKeys,
} from "../../scripts/build-offline.mjs";

function directoryFromUrl(url) {
  const pathname = decodeURIComponent(new URL(url).pathname);
  const normalized =
    process.platform === "win32" && /^\/[A-Za-z]:\//.test(pathname)
      ? pathname.slice(1)
      : pathname;
  return path.dirname(normalized);
}

const MODULE_DIR = directoryFromUrl(import.meta.url);
const PROJECT_ROOT = path.resolve(MODULE_DIR, "../..");
const DIST_DIR = path.join(PROJECT_ROOT, "dist", "1.0.0-rc.1");
const HTML_FILENAME = "apate-v1-restorer-offline-1.0.0-rc.1.html";
const HTML_PATH = path.join(DIST_DIR, HTML_FILENAME);
const MANIFEST_PATH = path.join(DIST_DIR, "manifest.json");
const SHA256SUMS_PATH = path.join(DIST_DIR, "SHA256SUMS");
const COMPAT_PATH = path.join(DIST_DIR, "compatibility.json");
const TOOL_VERSION = "1.0.0-rc.1";
const DANGEROUS_FS_APIS = Object.freeze([
  "showSaveFilePicker",
  "showDirectoryPicker",
  "getFileHandle",
  "createWritable",
  "removeEntry",
]);

function sha256Hex(data) {
  return createHash("sha256").update(data).digest("hex");
}

function snapshotDirectory(dir) {
  const snapshot = {};
  const entries = fs
    .readdirSync(dir, { withFileTypes: true })
    .sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    if (entry.isFile()) {
      snapshot[entry.name] = sha256Hex(fs.readFileSync(path.join(dir, entry.name)));
    }
  }
  return snapshot;
}

const INITIAL_WORKSPACE_DIST_SNAPSHOT = snapshotDirectory(DIST_DIR);

test("offline HTML single-file artifact matches manifest.json and SHA256SUMS", (t) => {
  if (!fs.existsSync(HTML_PATH)) {
    t.skip("awaiting build-offline output");
    return;
  }

  const htmlEntries = fs
    .readdirSync(DIST_DIR)
    .filter((name) => name.toLowerCase().endsWith(".html"))
    .sort();
  assert.deepEqual(
    htmlEntries,
    [HTML_FILENAME],
    "dist must contain exactly one self-contained offline HTML file",
  );

  const htmlBytes = fs.readFileSync(HTML_PATH);
  const actualHtmlSha256 = sha256Hex(htmlBytes);
  assert.ok(htmlBytes.byteLength > 0);

  const manifestBytes = fs.readFileSync(MANIFEST_PATH);
  const manifest = JSON.parse(manifestBytes.toString("utf8"));
  assert.equal(manifest.toolId, "apate-v1-restorer");
  assert.equal(manifest.version, "1.0.0-rc.1");
  assert.equal(manifest.format, "Legacy V1");
  assert.equal(manifest.artifact, HTML_FILENAME);
  assert.equal(manifest.sizeBytes, htmlBytes.byteLength);
  assert.equal(manifest.sha256, actualHtmlSha256);
  assert.equal(manifest.offlineSelfContained, true);
  assert.equal(manifest.externalDependencies, 0);

  const compatBytes = fs.readFileSync(COMPAT_PATH);
  const compat = JSON.parse(compatBytes.toString("utf8"));
  assert.equal(compat.toolId, "apate-v1-restorer");
  assert.equal(compat.version, TOOL_VERSION);
  assert.equal(compat.format, "Legacy V1");
  assert.equal(compat.artifact, HTML_FILENAME);
  assert.equal(
    compat.artifactSha256,
    actualHtmlSha256,
    "compatibility.json artifactSha256 must strictly match dist HTML SHA-256",
  );
  assert.equal(compat.artifactSizeBytes, htmlBytes.byteLength);
  assert.equal(
    manifest.sha256,
    compat.artifactSha256,
    "manifest.json sha256 and compatibility.json artifactSha256 must agree",
  );
  assert.ok(Array.isArray(compat.rows) && compat.rows.length > 0);
  const validStatuses = new Set(["PASS", "FAIL", "BLOCKED", "NOT_RUN"]);
  for (const row of compat.rows) {
    assert.equal(
      validStatuses.has(row.status),
      true,
      `invalid compatibility status: ${String(row.status)}`,
    );
    for (const field of ["browser", "os", "runMode", "saveMode"]) {
      assert.equal(typeof row[field], "string", `compatibility row missing ${field}`);
      assert.ok(row[field].length > 0, `compatibility row has empty ${field}`);
    }
  }

  const sumsText = fs.readFileSync(SHA256SUMS_PATH, "utf8");
  const sums = new Map();
  for (const rawLine of sumsText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.length === 0) {
      continue;
    }
    const match = line.match(/^([0-9a-f]{64})\s{2}(.+)$/);
    assert.ok(match, `Malformed SHA256SUMS line: ${rawLine}`);
    sums.set(match[2], match[1]);
  }

  assert.equal(
    sums.get(HTML_FILENAME),
    actualHtmlSha256,
    "SHA256SUMS HTML digest must match node:crypto",
  );
  assert.equal(
    sums.get("manifest.json"),
    sha256Hex(manifestBytes),
    "SHA256SUMS manifest digest must match node:crypto",
  );
  assert.equal(
    sums.get("compatibility.json"),
    sha256Hex(compatBytes),
    "SHA256SUMS compatibility.json digest must match node:crypto",
  );

  for (const [filename, expectedDigest] of sums.entries()) {
    const targetPath = path.join(DIST_DIR, filename);
    assert.ok(fs.existsSync(targetPath), `SHA256SUMS entry missing: ${filename}`);
    assert.equal(
      sha256Hex(fs.readFileSync(targetPath)),
      expectedDigest,
      `SHA256SUMS digest mismatch for ${filename}`,
    );
  }
});

test("offline HTML contract has no external scripts/styles, network URLs, or forbidden APIs", (t) => {
  if (!fs.existsSync(HTML_PATH)) {
    t.skip("awaiting build-offline output");
    return;
  }

  const htmlText = fs.readFileSync(HTML_PATH, "utf8");

  assert.match(
    htmlText,
    /<meta\s+http-equiv=["']Content-Security-Policy["']/i,
    "offline HTML must declare a Content-Security-Policy meta tag",
  );
  assert.match(htmlText, /default-src 'none'/, "CSP default-src must be 'none'");
  assert.match(htmlText, /connect-src 'none'/, "CSP connect-src must be 'none'");
  const cspMetaMatch = htmlText.match(
    /<meta\s+http-equiv=["']Content-Security-Policy["']\s+content="([^"]+)"/i,
  );
  assert.ok(cspMetaMatch, "offline HTML must declare a CSP meta tag with content");
  const csp = cspMetaMatch[1];
  for (const directive of [
    "default-src 'none'",
    "script-src 'unsafe-inline' blob:",
    "style-src 'unsafe-inline'",
    "worker-src blob:",
    "img-src data:",
    "connect-src 'none'",
    "font-src 'none'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
  ]) {
    assert.ok(csp.includes(directive), `strict CSP must include ${directive}`);
  }

  const forbiddenPatterns = [
    ["external <script src>", /<script\b[^>]*\bsrc\s*=/i],
    [
      "external stylesheet <link rel=stylesheet href=http>",
      /<link\b[^>]*\brel\s*=\s*["']?stylesheet["']?[^>]*\bhref\s*=\s*["']https?:/i,
    ],
    [
      "external <link href=http>",
      /<link\b[^>]*\bhref\s*=\s*["']https?:/i,
    ],
    ["http:// URL", /http:\/\//i],
    ["https:// URL", /https:\/\//i],
    ["HTMLCanvasElement", /\bHTMLCanvasElement\b/],
    [
      "getContext('2d'|'webgl')",
      /\bgetContext\s*\(\s*["'](?:2d|webgl2?|experimental-webgl)["']/i,
    ],
    ["fetch(", /\bfetch\s*\(/],
    ["XMLHttpRequest", /\bXMLHttpRequest\b/],
    ["WebSocket", /\bWebSocket\b/],
    ["navigator.sendBeacon", /\bsendBeacon\b/],
    ...DANGEROUS_FS_APIS.map((api) => [
      `dangerous filesystem API ${api}`,
      new RegExp(`\\b${api}\\b`),
    ]),
  ];

  for (const [label, pattern] of forbiddenPatterns) {
    assert.equal(
      pattern.test(htmlText),
      false,
      `offline HTML matched forbidden pattern: ${label}`,
    );
  }
});

test("P1-02-SAVE-02: delivered offline HTML resolves every data-i18n key cleanly with no raw key fallback or double periods", (tCtx) => {
  if (!fs.existsSync(HTML_PATH)) {
    tCtx.skip("awaiting build-offline output");
    return;
  }

  const htmlText = fs.readFileSync(HTML_PATH, "utf8");
  const hasKey = (dict, key) => {
    let cur = dict;
    for (const part of key.split(".")) {
      if (cur && typeof cur === "object" && Object.prototype.hasOwnProperty.call(cur, part)) {
        cur = cur[part];
      } else {
        return false;
      }
    }
    return typeof cur === "string";
  };

  // Check every data-i18n attribute exists in both zh-CN and en dictionaries
  // and its statically rendered inner text does not fall back to the raw key name.
  const dataI18nRegex = /\bdata-i18n="([^"]+)"[^>]*>([^<]*)</g;
  const seenKeys = [];
  for (const match of htmlText.matchAll(dataI18nRegex)) {
    const [, key, innerText] = match;
    seenKeys.push(key);
    assert.equal(
      hasKey(MESSAGES["zh-CN"], key),
      true,
      `offline HTML data-i18n key missing from zh-CN dictionary: ${key}`,
    );
    assert.equal(
      hasKey(MESSAGES.en, key),
      true,
      `offline HTML data-i18n key missing from en dictionary: ${key}`,
    );
    assert.notEqual(
      innerText.trim(),
      key,
      `offline HTML rendered raw i18n key name instead of localized text: ${key}`,
    );
  }
  assert.ok(seenKeys.length > 0, "offline HTML must contain data-i18n elements");

  // Retired keys must never appear anywhere in the delivered HTML.
  for (const retiredKey of [
    "cleanupFailedTitle",
    "saveActionManualGuardHint",
    "successTitle",
    "successSubtitle",
  ]) {
    assert.equal(
      htmlText.includes(`data-i18n="${retiredKey}"`) || htmlText.includes(`>${retiredKey}<`),
      false,
      `offline HTML still contains retired i18n key: ${retiredKey}`,
    );
  }

  // Error bodies composed with errorCodes.* must not produce trailing double punctuation.
  for (const locale of ["zh-CN", "en"]) {
    for (const [code, msg] of Object.entries(MESSAGES[locale].errorCodes)) {
      const rendered = t(locale, "errorGenericBody", { detail: msg });
      assert.equal(
        rendered.endsWith("。。"),
        false,
        `${locale} errorGenericBody(${code}) ends with 。。: ${rendered}`,
      );
      assert.equal(
        rendered.endsWith(".."),
        false,
        `${locale} errorGenericBody(${code}) ends with ..: ${rendered}`,
      );
      assert.equal(rendered.includes("。."), false, `${locale} ${code} mixes 。.`);
      assert.equal(rendered.includes(".。"), false, `${locale} ${code} mixes .。`);
    }
  }

  // P1-02-COPY-01/02 (preserved): bilingual original-name notice and bounded-download
  // CLI/download footer must remain present in both dictionaries and delivered HTML.
  assert.match(
    MESSAGES["zh-CN"].suggestedNameNote,
    /不在文件内部保存原始文件名/,
    "COPY-01 zh-CN suggestedNameNote must explain original filename is not stored",
  );
  assert.match(
    MESSAGES["zh-CN"].suggestedNameNote,
    /文件后缀仅用于生成建议输出名/,
    "COPY-01 zh-CN suggestedNameNote must explain suffix is only for suggested output name",
  );
  assert.match(
    MESSAGES.en.suggestedNameNote,
    /does not store the original filename/i,
    "COPY-01 en suggestedNameNote must explain original filename is not stored",
  );
  assert.match(
    MESSAGES.en.suggestedNameNote,
    /only used to suggest an output name/i,
    "COPY-01 en suggestedNameNote must explain suffix is only for suggested output name",
  );
  assert.match(
    MESSAGES["zh-CN"].footerCliNote,
    /有界浏览器下载（上限 256 MiB）/,
    "COPY-02 zh-CN footerCliNote must describe bounded browser downloads",
  );
  assert.match(
    MESSAGES.en.footerCliNote,
    /bounded browser downloads \(max 256 MiB\)/i,
    "COPY-02 en footerCliNote must describe bounded browser downloads",
  );
  for (const locale of ["zh-CN", "en"]) {
    assert.equal(
      htmlText.includes(MESSAGES[locale].suggestedNameNote),
      true,
      `offline HTML must include ${locale} COPY-01 suggestedNameNote`,
    );
    assert.equal(
      htmlText.includes(MESSAGES[locale].footerCliNote),
      true,
      `offline HTML must include ${locale} COPY-02 footerCliNote`,
    );
  }
});

test("SAVE-02-R5-04: deleting dynamic i18n keys fails assertI18nKeysPresent and any of 5 dangerous APIs fails assertNoForbiddenPatterns", () => {
  assert.doesNotThrow(() => assertI18nKeysPresent(MESSAGES));

  const requiredKeys = new Set(collectRequiredI18nKeys().map(({ key }) => key));
  const dynamicKeys = [
    "errorStatePossibleLeftoverTitle",
    "errorCodes.WRITE_ERROR",
    "envEngineFallbackReasonBlocked",
    "envEngineFallbackReasonRuntime",
  ];
  for (const key of dynamicKeys) {
    assert.equal(
      requiredKeys.has(key),
      true,
      `collectRequiredI18nKeys must include dynamic key ${key}`,
    );
  }

  function deleteKey(dict, key) {
    const parts = key.split(".");
    let current = dict;
    for (let i = 0; i < parts.length - 1; i += 1) {
      current = current[parts[i]];
    }
    delete current[parts[parts.length - 1]];
  }

  for (const key of dynamicKeys) {
    for (const locale of ["en", "zh-CN"]) {
      const mutated = structuredClone(MESSAGES);
      deleteKey(mutated[locale], key);
      assert.throws(
        () => assertI18nKeysPresent(mutated),
        (err) => err instanceof Error && err.message.includes(key),
        `removing ${locale} key "${key}" must block the build`,
      );
    }
    const mutatedBoth = structuredClone(MESSAGES);
    deleteKey(mutatedBoth.en, key);
    deleteKey(mutatedBoth["zh-CN"], key);
    assert.throws(
      () => assertI18nKeysPresent(mutatedBoth),
      (err) => err instanceof Error && err.message.includes(key),
      `removing "${key}" from both locales must block the build`,
    );
  }

  for (const api of DANGEROUS_FS_APIS) {
    const sample = `<script>const h = await target.${api}("demo");</script>`;
    assert.equal(
      FORBIDDEN_PATTERNS.some((pattern) => pattern.test(sample)),
      true,
      `FORBIDDEN_PATTERNS must include a pattern for ${api}`,
    );
    assert.throws(
      () => assertNoForbiddenPatterns("synthetic-r5.html", sample),
      (err) => err instanceof Error && /matched forbidden pattern/.test(err.message),
      `HTML containing ${api} must be rejected by assertNoForbiddenPatterns`,
    );
    assert.throws(
      () => assertNoForbiddenPatterns("synthetic-r5.html", `window.${api}`),
      /matched forbidden pattern/,
      `bare reference to ${api} must be rejected`,
    );
  }
  assert.doesNotThrow(() =>
    assertNoForbiddenPatterns("clean-synthetic.html", "<div>bounded Blob download</div>"),
  );
  if (fs.existsSync(HTML_PATH)) {
    assert.doesNotThrow(() =>
      assertNoForbiddenPatterns(HTML_FILENAME, fs.readFileSync(HTML_PATH, "utf8")),
    );
  }
});

test("P1-02-SAVE-01 (R5): delivered offline HTML and src/io/save.js have zero hits for all 5 dangerous filesystem APIs; bounded Blob is the sole delivery path", (t) => {
  if (!fs.existsSync(HTML_PATH)) {
    t.skip("awaiting build-offline output");
    return;
  }

  const htmlText = fs.readFileSync(HTML_PATH, "utf8");
  const saveSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "io", "save.js"),
    "utf8",
  );
  assert.ok(saveSource.length > 0);
  for (const api of DANGEROUS_FS_APIS) {
    const apiPattern = new RegExp(`\\b${api}\\b`);
    const callPattern = new RegExp(`\\b${api}\\s*\\(`);
    assert.equal(
      apiPattern.test(htmlText),
      false,
      `offline HTML must have zero hits for dangerous API ${api}`,
    );
    assert.equal(
      callPattern.test(htmlText),
      false,
      `offline HTML must have zero calls to dangerous API ${api}`,
    );
    assert.equal(
      apiPattern.test(saveSource),
      false,
      `src/io/save.js must have zero hits for dangerous API ${api}`,
    );
    assert.equal(
      callPattern.test(saveSource),
      false,
      `src/io/save.js must have zero calls to dangerous API ${api}`,
    );
  }
  assert.doesNotThrow(
    () => assertNoForbiddenPatterns(HTML_FILENAME, htmlText),
    "delivered HTML must pass build-offline forbidden pattern scan",
  );
  assert.match(htmlText, /blob-download-bounded/, "HTML must declare bounded Blob save mode");
  assert.match(
    htmlText,
    /no-atomic-exclusive-create/,
    "HTML must state the streaming disabled reason",
  );
  assert.match(
    htmlText,
    /EXCEEDS_BLOB_FALLBACK_LIMIT/,
    "HTML must retain bounded-download over-limit refusal",
  );
  assert.equal(
    htmlText.includes("browser-managed"),
    true,
    "HTML must retain browser-managed download output naming",
  );
  assert.equal(
    htmlText.includes("有界浏览器下载"),
    true,
    "HTML must include zh-CN bounded browser download copy",
  );
  assert.equal(
    htmlText.includes("Bounded Browser Download"),
    true,
    "HTML must include en bounded browser download copy",
  );
});

const STALE_PASS_COMPATIBILITY = {
  toolId: "apate-v1-restorer",
  version: TOOL_VERSION,
  format: "Legacy V1",
  artifact: HTML_FILENAME,
  artifactSha256: "a".repeat(64),
  artifactSizeBytes: 1,
  evidenceSource: "stale pre-existing PASS matrix",
  rows: [
    {
      browser: "Stale Pre-existing Browser",
      os: "Stale OS",
      runMode: "stale file:// run",
      saveMode: "blob-download-bounded",
      maxTestedBytes: 11,
      status: "PASS",
      notes: "Stale PASS that must never be carried forward.",
    },
  ],
};

function createEvidence(htmlBytes, overrides = {}) {
  return {
    version: TOOL_VERSION,
    htmlBytes: htmlBytes.byteLength,
    htmlSha256: sha256Hex(htmlBytes),
    rows: [
      {
        browser: "Evidence Chrome Test",
        os: "macOS (arm64)",
        runMode: "file:// offline cold start",
        saveMode: "blob-download-bounded",
        maxTestedBytes: 11,
        status: "PASS",
        notes: "verified evidence row",
      },
    ],
    ...overrides,
  };
}

function createIsolatedBuildCopy() {
  const tmpRoot = fs.mkdtempSync(path.join("/tmp", "apate-p102-r3-evid-test-"));
  const copyRoot = path.join(tmpRoot, "web-restorer");
  const copySrc = path.join(copyRoot, "src");
  const copyScripts = path.join(copyRoot, "scripts");
  const copyDist = path.join(copyRoot, "dist", TOOL_VERSION);
  const buildScript = path.join(copyScripts, "build-offline.mjs");
  const htmlPath = path.join(copyDist, HTML_FILENAME);
  const compatPath = path.join(copyDist, "compatibility.json");
  const manifestPath = path.join(copyDist, "manifest.json");
  const sumsPath = path.join(copyDist, "SHA256SUMS");

  fs.mkdirSync(copyDist, { recursive: true });
  fs.cpSync(path.join(PROJECT_ROOT, "src"), copySrc, { recursive: true });
  fs.cpSync(path.join(PROJECT_ROOT, "scripts"), copyScripts, { recursive: true });
  fs.copyFileSync(
    path.join(PROJECT_ROOT, "package.json"),
    path.join(copyRoot, "package.json"),
  );
  for (const readme of ["README-zh-CN.md", "README-en.md"]) {
    fs.copyFileSync(path.join(DIST_DIR, readme), path.join(copyDist, readme));
  }
  fs.writeFileSync(
    compatPath,
    JSON.stringify(STALE_PASS_COMPATIBILITY, null, 2) + "\n",
    "utf8",
  );

  return {
    tmpRoot,
    copyRoot,
    copyDist,
    copySrc,
    buildScript,
    htmlPath,
    compatPath,
    manifestPath,
    sumsPath,
    run(args = []) {
      return spawnSync(process.execPath, [buildScript, ...args], {
        cwd: copyRoot,
        encoding: "utf8",
      });
    },
    cleanup() {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
      assert.equal(
        fs.existsSync(tmpRoot),
        false,
        `isolated temp copy must be removed: ${tmpRoot}`,
      );
    },
  };
}

function describeBuildFailure(result) {
  return String(result.stderr || result.stdout || result.error || "no build output");
}

test("P1-02-EVID-01: build without --evidence overwrites stale PASS compatibility.json with all NOT_RUN", () => {
  const copy = createIsolatedBuildCopy();
  try {
    const seeded = JSON.parse(fs.readFileSync(copy.compatPath, "utf8"));
    assert.equal(
      seeded.rows.filter((row) => row.status === "PASS").length,
      1,
      "test setup must seed an old PASS compatibility.json",
    );

    const result = copy.run([]);
    assert.equal(result.status, 0, `build failed: ${describeBuildFailure(result)}`);
    assert.equal(fs.existsSync(copy.htmlPath), true);

    const htmlBytes = fs.readFileSync(copy.htmlPath);
    const htmlSha256 = sha256Hex(htmlBytes);
    const compat = JSON.parse(fs.readFileSync(copy.compatPath, "utf8"));

    assert.equal(compat.toolId, "apate-v1-restorer");
    assert.equal(compat.version, TOOL_VERSION);
    assert.equal(compat.format, "Legacy V1");
    assert.equal(compat.artifact, HTML_FILENAME);
    assert.equal(compat.artifactSha256, htmlSha256);
    assert.equal(compat.artifactSizeBytes, htmlBytes.byteLength);
    assert.ok(Array.isArray(compat.rows) && compat.rows.length > 0);
    assert.equal(
      compat.rows.filter((row) => row.status === "PASS").length,
      0,
      "no-evidence build must emit 0 PASS rows",
    );
    assert.equal(
      compat.rows.every((row) => row.status === "NOT_RUN"),
      true,
      "every row must be NOT_RUN without verified evidence",
    );
    assert.match(compat.evidenceSource, /NOT_RUN/i);

    const manifest = JSON.parse(fs.readFileSync(copy.manifestPath, "utf8"));
    assert.equal(manifest.sha256, htmlSha256);
    assert.equal(manifest.sizeBytes, htmlBytes.byteLength);
    const sumsText = fs.readFileSync(copy.sumsPath, "utf8");
    assert.equal(sumsText.includes(`${htmlSha256}  ${HTML_FILENAME}`), true);
  } finally {
    copy.cleanup();
  }
  assert.deepEqual(snapshotDirectory(DIST_DIR), INITIAL_WORKSPACE_DIST_SNAPSHOT);
});

test("P1-02-EVID-01: mismatched --evidence exits non-zero and emits no PASS matrix", () => {
  const copy = createIsolatedBuildCopy();
  try {
    const baseline = copy.run([]);
    assert.equal(
      baseline.status,
      0,
      `baseline build failed: ${describeBuildFailure(baseline)}`,
    );
    const htmlBytes = fs.readFileSync(copy.htmlPath);
    const baselineSha = sha256Hex(htmlBytes);
    const baselineSize = htmlBytes.byteLength;
    assert.ok(baselineSize > 0);
    const validEvidence = createEvidence(htmlBytes);

    const mismatchCases = [
      {
        label: "wrong-htmlSha256",
        overrides: { htmlSha256: "0".repeat(64) },
        expectedStderr: /Refusing stale evidence: htmlSha256 mismatch/,
      },
      {
        label: "wrong-htmlBytes",
        overrides: { htmlBytes: baselineSize + 1 },
        expectedStderr: /Refusing stale evidence: htmlBytes mismatch/,
      },
      {
        label: "wrong-version",
        overrides: { version: "1.0.0-rc.0" },
        expectedStderr: /Refusing stale evidence: version mismatch/,
      },
    ];

    for (const mismatch of mismatchCases) {
      fs.writeFileSync(
        copy.compatPath,
        JSON.stringify(STALE_PASS_COMPATIBILITY, null, 2) + "\n",
        "utf8",
      );
      const beforeCompatBytes = fs.readFileSync(copy.compatPath);
      const evidencePath = path.join(
        copy.tmpRoot,
        `evidence-${mismatch.label}.json`,
      );
      fs.writeFileSync(
        evidencePath,
        JSON.stringify({ ...validEvidence, ...mismatch.overrides }, null, 2) + "\n",
        "utf8",
      );

      const result = copy.run(["--evidence", evidencePath]);
      assert.notEqual(
        result.status,
        0,
        `${mismatch.label}: process must exit non-zero`,
      );
      assert.match(
        result.stderr,
        mismatch.expectedStderr,
        `${mismatch.label}: stderr`,
      );
      const afterCompatBytes = fs.readFileSync(copy.compatPath);
      assert.equal(
        afterCompatBytes.equals(beforeCompatBytes),
        true,
        `${mismatch.label}: failed build must not rewrite compatibility.json`,
      );
      const afterCompat = JSON.parse(afterCompatBytes.toString("utf8"));
      assert.notEqual(
        afterCompat.artifactSha256,
        baselineSha,
        `${mismatch.label}: stale compatibility must not be rebound to new HTML`,
      );
    }

    // Without any pre-existing compatibility.json, a rejected evidence build must emit none.
    fs.rmSync(copy.compatPath, { force: true });
    const freshRejectPath = path.join(
      copy.tmpRoot,
      "evidence-reject-fresh-dir.json",
    );
    fs.writeFileSync(
      freshRejectPath,
      JSON.stringify(
        { ...validEvidence, htmlSha256: "f".repeat(64) },
        null,
        2,
      ) + "\n",
      "utf8",
    );
    const freshRejected = copy.run(["--evidence", freshRejectPath]);
    assert.notEqual(freshRejected.status, 0);
    assert.match(freshRejected.stderr, /Refusing stale evidence: htmlSha256 mismatch/);
    assert.equal(
      fs.existsSync(copy.compatPath),
      false,
      "rejected evidence build must not emit compatibility.json",
    );

    // Sanity check: exact matching evidence is accepted and binds PASS rows to this HTML digest.
    const validEvidencePath = path.join(copy.tmpRoot, "evidence-valid.json");
    fs.writeFileSync(
      validEvidencePath,
      JSON.stringify(validEvidence, null, 2) + "\n",
      "utf8",
    );
    const accepted = copy.run(["--evidence", validEvidencePath]);
    assert.equal(
      accepted.status,
      0,
      `valid evidence build failed: ${describeBuildFailure(accepted)}`,
    );
    const acceptedCompat = JSON.parse(fs.readFileSync(copy.compatPath, "utf8"));
    assert.equal(acceptedCompat.artifactSha256, baselineSha);
    assert.equal(acceptedCompat.artifactSizeBytes, baselineSize);
    assert.equal(
      acceptedCompat.rows.some((row) => row.status === "PASS"),
      true,
    );
    assert.match(acceptedCompat.evidenceSource, /verified --evidence/i);
  } finally {
    copy.cleanup();
  }
  assert.deepEqual(snapshotDirectory(DIST_DIR), INITIAL_WORKSPACE_DIST_SNAPSHOT);
});

test("P1-02-EVID-01: 1-byte source/HTML change rejects old HTML --evidence without inheriting PASS", () => {
  const copy = createIsolatedBuildCopy();
  try {
    const baseline = copy.run([]);
    assert.equal(
      baseline.status,
      0,
      `baseline build failed: ${describeBuildFailure(baseline)}`,
    );
    const baselineHtml = fs.readFileSync(copy.htmlPath);
    const baselineSha = sha256Hex(baselineHtml);
    const baselineSize = baselineHtml.byteLength;
    const evidence = createEvidence(baselineHtml);
    const evidencePath = path.join(copy.tmpRoot, "evidence-old-html.json");
    fs.writeFileSync(
      evidencePath,
      JSON.stringify(evidence, null, 2) + "\n",
      "utf8",
    );

    // Confirm the evidence matches the original HTML before mutating the source.
    const accepted = copy.run(["--evidence", evidencePath]);
    assert.equal(
      accepted.status,
      0,
      `baseline evidence should be accepted: ${describeBuildFailure(accepted)}`,
    );
    const acceptedCompat = JSON.parse(fs.readFileSync(copy.compatPath, "utf8"));
    assert.equal(acceptedCompat.artifactSha256, baselineSha);
    assert.equal(
      acceptedCompat.rows.some((row) => row.status === "PASS"),
      true,
    );

    // Variant A: append exactly 1 byte to a source stylesheet so rebuilt HTML grows by 1 byte.
    const stylesPath = path.join(copy.copySrc, "ui", "styles.css");
    const originalStyles = fs.readFileSync(stylesPath, "utf8");
    assert.ok(originalStyles.includes(":root {"));
    const changedStyles = originalStyles.replace(":root {", ":root  {");
    assert.equal(
      Buffer.byteLength(changedStyles, "utf8"),
      Buffer.byteLength(originalStyles, "utf8") + 1,
    );
    fs.writeFileSync(stylesPath, changedStyles, "utf8");

    fs.rmSync(copy.compatPath, { force: true });
    const sizeRejected = copy.run(["--evidence", evidencePath]);
    assert.notEqual(
      sizeRejected.status,
      0,
      "1-byte HTML size change must reject old HTML evidence",
    );
    assert.match(sizeRejected.stderr, /Refusing stale evidence: htmlBytes mismatch/);
    const rebuiltAfterSize = fs.readFileSync(copy.htmlPath);
    assert.equal(rebuiltAfterSize.byteLength, baselineSize + 1);
    assert.notEqual(sha256Hex(rebuiltAfterSize), baselineSha);
    assert.equal(
      fs.existsSync(copy.compatPath),
      false,
      "rejected build must not inherit old PASS compatibility.json",
    );

    // Variant B: restore stylesheet and change exactly 1 byte in the HTML template (same length).
    fs.writeFileSync(stylesPath, originalStyles, "utf8");
    const templatePath = path.join(copy.copySrc, "ui", "template.js");
    const originalTemplate = fs.readFileSync(templatePath, "utf8");
    assert.ok(originalTemplate.includes('id="apate-app"'));
    const changedTemplate = originalTemplate.replace(
      'id="apate-app"',
      'id="apate-apf"',
    );
    assert.equal(
      Buffer.byteLength(changedTemplate, "utf8"),
      Buffer.byteLength(originalTemplate, "utf8"),
    );
    assert.notEqual(changedTemplate, originalTemplate);
    fs.writeFileSync(templatePath, changedTemplate, "utf8");

    const shaRejected = copy.run(["--evidence", evidencePath]);
    assert.notEqual(
      shaRejected.status,
      0,
      "1-byte HTML digest change must reject old HTML evidence",
    );
    assert.match(shaRejected.stderr, /Refusing stale evidence: htmlSha256 mismatch/);
    const rebuiltAfterDigest = fs.readFileSync(copy.htmlPath);
    assert.equal(rebuiltAfterDigest.byteLength, baselineSize);
    assert.notEqual(sha256Hex(rebuiltAfterDigest), baselineSha);
    assert.equal(
      fs.existsSync(copy.compatPath),
      false,
      "rejected build must not inherit old PASS compatibility.json",
    );
  } finally {
    copy.cleanup();
  }
  assert.deepEqual(snapshotDirectory(DIST_DIR), INITIAL_WORKSPACE_DIST_SNAPSHOT);
});
