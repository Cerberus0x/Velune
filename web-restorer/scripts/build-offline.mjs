import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const TOOL_ID = "apate-v1-restorer";
const TOOL_VERSION = "1.0.0-rc.1";
const FORMAT_COMPAT = "Legacy V1";
const HTML_FILENAME = `${TOOL_ID}-offline-${TOOL_VERSION}.html`;

const __dirname = dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = resolve(__dirname, "..");
const SRC_ROOT = join(PROJECT_ROOT, "src");
const DIST_DIR = join(PROJECT_ROOT, "dist", TOOL_VERSION);

export const FORBIDDEN_PATTERNS = [
  /fonts\.googleapis\.com/i,
  /fonts\.gstatic\.com/i,
  /google-analytics\.com/i,
  /googletagmanager\.com/i,
  /react\.bits/i,
  /react-bits/i,
  /magicui/i,
  /magic-ui/i,
  /hls\.js/i,
  /application\/vnd\.apple\.mpegurl/i,
  /\bHTMLCanvasElement\b/,
  /\bgetContext\s*\(\s*["'](?:2d|webgl2?|experimental-webgl)/i,
  /<script\b[^>]*\bsrc\s*=/i,
  /<link\b[^>]*\bhref\s*=/i,
  /\bXMLHttpRequest\b/,
  /\bWebSocket\b/,
  /\bfetch\s*\(/,
  /\bcrypto\.subtle\b/,
  /\bsendBeacon\b/,
  /\bshowSaveFilePicker\b/,
  /\bshowDirectoryPicker\b/,
  /\bgetFileHandle\b/,
  /\bcreateWritable\b/,
  /\bremoveEntry\b/,
];

function sha256Hex(bufferOrString) {
  return createHash("sha256").update(bufferOrString).digest("hex");
}

function escapeJsonForInlineScript(value) {
  return JSON.stringify(value)
    .replace(/<\/script/gi, "<\\/script")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

function escapeJsBodyForInlineScript(code) {
  return code.replace(/<\/script/gi, "<\\/script");
}

function parseNamedSpecifiers(specBlock) {
  return specBlock
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .map((part) => {
      const m = part.match(/^([A-Za-z_$][\w$]*)\s+as\s+([A-Za-z_$][\w$]*)$/);
      if (m) return { imported: m[1], local: m[2] };
      return { imported: part, local: part };
    });
}

function collectModuleGraph(entryAbsPath) {
  const ordered = [];
  const visited = new Set();

  function visit(absPath) {
    const normalized = resolve(absPath);
    if (visited.has(normalized)) return;
    if (!existsSync(normalized)) {
      throw new Error(`Missing module: ${normalized}`);
    }
    visited.add(normalized);
    const source = readFileSync(normalized, "utf8");
    const deps = [];

    // Match static import / export-from statements at top level lines
    const depRegex =
      /(?:^|\n)\s*(?:import|export)\s+(?:[^"'`]*?\s+from\s+)?["'](\.[^"']+)["']\s*;?/g;
    let match;
    while ((match = depRegex.exec(source)) !== null) {
      let target = resolve(dirname(normalized), match[1]);
      if (!target.endsWith(".js")) target += ".js";
      deps.push(target);
      visit(target);
    }

    ordered.push({ id: toModuleId(normalized), absPath: normalized, source, deps });
  }

  visit(entryAbsPath);
  return ordered;
}

function toModuleId(absPath) {
  return relative(SRC_ROOT, absPath).split("\\").join("/");
}

function resolveImportId(fromAbsPath, specifier) {
  let target = resolve(dirname(fromAbsPath), specifier);
  if (!target.endsWith(".js")) target += ".js";
  return toModuleId(target);
}

/**
 * Deterministic zero-dependency transformer converting clean project ES modules
 * into a CommonJS-like inline module registry compatible with classic <script>
 * and Blob Workers on file:// without external bundlers.
 */
function transformEsmToCjs(source, absPath) {
  const exportedNames = new Set();
  let reqCounter = 0;
  let code = source;

  // 1. export * from "./x.js";
  code = code.replace(
    /(^|\n)export\s+\*\s+from\s+["'](\.[^"']+)["']\s*;?/g,
    (_, lead, spec) => `${lead}Object.assign(__exp, __req(${JSON.stringify(resolveImportId(absPath, spec))}));`,
  );

  // 2. export { a, b as c } from "./x.js";
  code = code.replace(
    /(^|\n)export\s*\{([^}]*)\}\s*from\s+["'](\.[^"']+)["']\s*;?/g,
    (_, lead, specBlock, spec) => {
      const tmp = `__re${reqCounter++}`;
      const specs = parseNamedSpecifiers(specBlock);
      const assigns = specs
        .map((s) => `__exp[${JSON.stringify(s.local)}] = ${tmp}[${JSON.stringify(s.imported)}];`)
        .join(" ");
      return `${lead}const ${tmp} = __req(${JSON.stringify(resolveImportId(absPath, spec))}); ${assigns}`;
    },
  );

  // 3. import default, { named } from "./x.js";
  code = code.replace(
    /(^|\n)import\s+([A-Za-z_$][\w$]*)\s*,\s*\{([\s\S]*?)\}\s*from\s+["'](\.[^"']+)["']\s*;?/g,
    (_, lead, defName, specBlock, spec) => {
      const tmp = `__imp${reqCounter++}`;
      const id = resolveImportId(absPath, spec);
      const props = parseNamedSpecifiers(specBlock)
        .map((s) => (s.imported === s.local ? s.local : `${s.imported}: ${s.local}`))
        .join(", ");
      return `${lead}const ${tmp} = __req(${JSON.stringify(id)}); const ${defName} = ${tmp}.default; const { ${props} } = ${tmp};`;
    },
  );

  // 4. import * as ns from "./x.js";
  code = code.replace(
    /(^|\n)import\s*\*\s*as\s+([A-Za-z_$][\w$]*)\s+from\s+["'](\.[^"']+)["']\s*;?/g,
    (_, lead, ns, spec) => `${lead}const ${ns} = __req(${JSON.stringify(resolveImportId(absPath, spec))});`,
  );

  // 5. import { a, b as c } from "./x.js"; (supports multiline)
  code = code.replace(
    /(^|\n)import\s*\{([\s\S]*?)\}\s*from\s+["'](\.[^"']+)["']\s*;?/g,
    (_, lead, specBlock, spec) => {
      const id = resolveImportId(absPath, spec);
      const props = parseNamedSpecifiers(specBlock)
        .map((s) => (s.imported === s.local ? s.local : `${s.imported}: ${s.local}`))
        .join(", ");
      return `${lead}const { ${props} } = __req(${JSON.stringify(id)});`;
    },
  );

  // 6. import def from "./x.js";
  code = code.replace(
    /(^|\n)import\s+([A-Za-z_$][\w$]*)\s+from\s+["'](\.[^"']+)["']\s*;?/g,
    (_, lead, defName, spec) => `${lead}const ${defName} = (__req(${JSON.stringify(resolveImportId(absPath, spec))})).default;`,
  );

  // 7. import "./x.js";
  code = code.replace(
    /(^|\n)import\s+["'](\.[^"']+)["']\s*;?/g,
    (_, lead, spec) => `${lead}__req(${JSON.stringify(resolveImportId(absPath, spec))});`,
  );

  // 8. export default ...
  code = code.replace(/(^|\n)export\s+default\s+/, (_, lead) => `${lead}__exp.default = `);

  // 9. export async function / export function / export class
  code = code.replace(
    /(^|\n)export\s+(async\s+)?function\s+(\*?\s*)?([A-Za-z_$][\w$]*)/g,
    (_, lead, isAsync, star, name) => {
      exportedNames.add(name);
      return `${lead}${isAsync || ""}function ${star || ""}${name}`;
    },
  );
  code = code.replace(
    /(^|\n)export\s+class\s+([A-Za-z_$][\w$]*)/g,
    (_, lead, name) => {
      exportedNames.add(name);
      return `${lead}class ${name}`;
    },
  );

  // 10. export const / let / var name = ...
  code = code.replace(
    /(^|\n)export\s+(const|let|var)\s+([A-Za-z_$][\w$]*)/g,
    (_, lead, kw, name) => {
      exportedNames.add(name);
      return `${lead}${kw} ${name}`;
    },
  );

  // 11. export { a, b as c };
  const trailingExports = [];
  code = code.replace(/(^|\n)export\s*\{([\s\S]*?)\}\s*;?/g, (_, lead, specBlock) => {
    const specs = parseNamedSpecifiers(specBlock);
    for (const s of specs) {
      trailingExports.push(`__exp[${JSON.stringify(s.local)}] = ${s.imported};`);
    }
    return lead;
  });

  // Expose live-safe bindings for declared functions/classes/consts
  const tail = [];
  for (const name of exportedNames) {
    tail.push(`__exp[${JSON.stringify(name)}] = ${name};`);
  }
  tail.push(...trailingExports);

  return `${code}\n${tail.join("\n")}\n`;
}

export function buildBundleScript(entryAbsPath, returnExports = false) {
  const modules = collectModuleGraph(entryAbsPath);
  const entryId = toModuleId(entryAbsPath);
  const defs = modules.map((mod) => {
    const transformed = transformEsmToCjs(mod.source, mod.absPath);
    return `  ${JSON.stringify(mod.id)}: function (__req, __exp) {\n${transformed}\n  }`;
  });

  return `(function () {
  "use strict";
  const __mods = {
${defs.join(",\n")}
  };
  const __cache = Object.create(null);
  function __req(id) {
    if (Object.prototype.hasOwnProperty.call(__cache, id)) {
      return __cache[id];
    }
    const factory = __mods[id];
    if (!factory) {
      throw new Error("Module not found: " + id);
    }
    const exp = Object.create(null);
    __cache[id] = exp;
    factory(__req, exp);
    return exp;
  }
  ${returnExports ? "return " : ""}__req(${JSON.stringify(entryId)});
})();`;
}

export function assertNoForbiddenPatterns(label, text) {
  for (const pattern of FORBIDDEN_PATTERNS) {
    if (pattern.test(text)) {
      throw new Error(`Compliance check failed on ${label}: matched forbidden pattern ${pattern}`);
    }
  }
}

function hasI18nKey(dict, key) {
  if (!dict || typeof dict !== "object") return false;
  const parts = key.split(".");
  let cur = dict;
  for (const part of parts) {
    if (cur && typeof cur === "object" && Object.prototype.hasOwnProperty.call(cur, part)) {
      cur = cur[part];
    } else {
      return false;
    }
  }
  return typeof cur === "string" && cur.trim().length > 0;
}

function listJsFilesRecursively(dirPath) {
  if (!existsSync(dirPath)) return [];
  const results = [];
  for (const entry of readdirSync(dirPath, { withFileTypes: true })) {
    const full = join(dirPath, entry.name);
    if (entry.isDirectory()) {
      results.push(...listJsFilesRecursively(full));
    } else if (entry.isFile() && entry.name.endsWith(".js")) {
      results.push(full);
    }
  }
  return results.sort();
}

function extractFrozenObjectValues(source, constName) {
  const regex = new RegExp(
    `export\\s+const\\s+${constName}\\s*=\\s*Object\\.freeze\\s*\\(\\{([\\s\\S]*?)\\}\\)`,
  );
  const match = source.match(regex);
  if (!match) return [];
  const values = [];
  for (const m of match[1].matchAll(/:\s*["']([^"']+)["']/g)) {
    values.push(m[1]);
  }
  return values;
}

function flattenDictionaryLeaves(obj, prefix = "", out = new Map(), invalid = []) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    invalid.push(`${prefix || "<root>"}: expected plain object`);
    return { out, invalid };
  }
  for (const key of Object.keys(obj)) {
    const path = prefix ? `${prefix}.${key}` : key;
    const val = obj[key];
    if (val && typeof val === "object" && !Array.isArray(val)) {
      const childKeys = Object.keys(val);
      if (childKeys.length === 0) {
        invalid.push(`${path}: empty object`);
      } else {
        flattenDictionaryLeaves(val, path, out, invalid);
      }
    } else if (typeof val === "string") {
      if (val.trim().length === 0) {
        invalid.push(`${path}: empty string value`);
      }
      out.set(path, val);
    } else {
      invalid.push(`${path}: expected non-empty string leaf, got ${val === null ? "null" : typeof val}`);
    }
  }
  return { out, invalid };
}

/**
 * Collect all static and dynamic i18n keys referenced across `src/`.
 * Covers:
 * - Static `data-i18n="..."` attributes and literal `t(lang|state.lang, "...")` calls
 * - Dynamic `envEngineFallbackReason*` assignments/keys
 * - All `errorCodes.<CODE>` from `SAVE_ERROR_CODE` exports and `src/` error constructors/literals
 * - All `maskNames.<KIND>` from `BUILT_IN_MASK_KIND`
 * - Direct `dict.<prop>` lookups in `src/ui/formatters.js`
 *
 * @returns {Array<{ source: string, key: string }>}
 */
export function collectRequiredI18nKeys() {
  const required = [];
  const seen = new Set();
  const add = (source, key) => {
    if (!key) return;
    const token = `${source}::${key}`;
    if (seen.has(token)) return;
    seen.add(token);
    required.push({ source, key });
  };

  // Explicit engine fallback reason keys used dynamically via `reasonKey`
  for (const key of [
    "envEngineFallbackReasonBlocked",
    "envEngineFallbackReasonUnavailable",
    "envEngineFallbackReasonRuntime",
  ]) {
    add("engine-fallback", key);
  }

  // Static & dynamic UI keys
  const uiDir = join(SRC_ROOT, "ui");
  for (const filePath of listJsFilesRecursively(uiDir)) {
    const fileName = relative(SRC_ROOT, filePath).split("\\").join("/");
    if (fileName.endsWith("/i18n.js")) continue;
    const text = readFileSync(filePath, "utf8");

    if (fileName.endsWith("/template.js")) {
      for (const m of text.matchAll(/data-i18n="([^"]+)"/g)) {
        add(fileName, m[1]);
      }
    }
    for (const m of text.matchAll(/\bt\(\s*(?:state\.lang|lang)\s*,\s*["']([^"']+)["']/g)) {
      add(fileName, m[1]);
    }
    for (const m of text.matchAll(/["'](envEngineFallbackReason[A-Za-z0-9_]+)["']/g)) {
      add(fileName, m[1]);
    }
    for (const m of text.matchAll(/["'](errorCodes\.[A-Z][A-Z0-9_]*)["']/g)) {
      add(fileName, m[1]);
    }
    for (const m of text.matchAll(/\bdict\.([A-Za-z_$][\w$]*)\b/g)) {
      const prop = m[1];
      if (prop !== "maskNames" && prop !== "errorCodes") {
        add(fileName, prop);
      }
    }
  }

  // Frozen exports from constants.js and save.js
  const constantsPath = join(SRC_ROOT, "core", "constants.js");
  if (existsSync(constantsPath)) {
    const constantsSrc = readFileSync(constantsPath, "utf8");
    for (const code of extractFrozenObjectValues(constantsSrc, "SAVE_ERROR_CODE")) {
      add("src/core/constants.js:SAVE_ERROR_CODE", `errorCodes.${code}`);
    }
    for (const kind of extractFrozenObjectValues(constantsSrc, "BUILT_IN_MASK_KIND")) {
      add("src/core/constants.js:BUILT_IN_MASK_KIND", `maskNames.${kind}`);
    }
  }
  const savePath = join(SRC_ROOT, "io", "save.js");
  if (existsSync(savePath)) {
    const saveSrc = readFileSync(savePath, "utf8");
    for (const code of extractFrozenObjectValues(saveSrc, "SAVE_ERROR_CODE")) {
      add("src/io/save.js:SAVE_ERROR_CODE", `errorCodes.${code}`);
    }
  }

  // Scan core/io/worker for all errorCodes.* and error code literals
  for (const subDir of ["core", "io", "worker"]) {
    for (const filePath of listJsFilesRecursively(join(SRC_ROOT, subDir))) {
      const fileName = relative(SRC_ROOT, filePath).split("\\").join("/");
      const text = readFileSync(filePath, "utf8");
      for (const m of text.matchAll(/["'](errorCodes\.[A-Z][A-Z0-9_]*)["']/g)) {
        add(fileName, m[1]);
      }
      for (const m of text.matchAll(/\bcode\s*:\s*["']([A-Z][A-Z0-9_]+)["']/g)) {
        add(fileName, `errorCodes.${m[1]}`);
      }
      for (const m of text.matchAll(/\b(?:new\s+LegacyV1Error|createSaveError)\(\s*["']([A-Z][A-Z0-9_]+)["']/g)) {
        add(fileName, `errorCodes.${m[1]}`);
      }
    }
  }

  return required;
}

export function assertI18nKeysPresent(messages) {
  if (!messages || typeof messages !== "object") {
    throw new Error("i18n key check failed: messages dictionary must be an object");
  }
  const locales = ["zh-CN", "en"];
  const problems = [];

  for (const locale of locales) {
    if (!messages[locale] || typeof messages[locale] !== "object" || Array.isArray(messages[locale])) {
      problems.push(`missing locale dictionary "${locale}"`);
    }
  }
  if (problems.length > 0) {
    throw new Error(`i18n key check failed:\n  ${problems.join("\n  ")}`);
  }

  // 1. Check all static and dynamic required keys exist with non-empty strings in both locales.
  const required = collectRequiredI18nKeys();
  for (const { source, key } of required) {
    for (const locale of locales) {
      if (!hasI18nKey(messages[locale], key)) {
        problems.push(`${source}: missing or empty ${locale} i18n key "${key}"`);
      }
    }
  }

  // 2. Enforce strict recursive key-set equality and non-empty string leaves across zh-CN and en.
  const zh = flattenDictionaryLeaves(messages["zh-CN"]);
  const en = flattenDictionaryLeaves(messages.en);
  for (const err of zh.invalid) {
    problems.push(`zh-CN invalid leaf ${err}`);
  }
  for (const err of en.invalid) {
    problems.push(`en invalid leaf ${err}`);
  }
  for (const key of zh.out.keys()) {
    if (!en.out.has(key)) {
      problems.push(`dictionary parity mismatch: en is missing key "${key}"`);
    }
  }
  for (const key of en.out.keys()) {
    if (!zh.out.has(key)) {
      problems.push(`dictionary parity mismatch: zh-CN is missing key "${key}"`);
    }
  }

  if (problems.length > 0) {
    throw new Error(`i18n key check failed:\n  ${problems.join("\n  ")}`);
  }
}

function defaultCompatibilityMatrix(htmlSha, htmlSize) {
  return {
    toolId: TOOL_ID,
    version: TOOL_VERSION,
    format: FORMAT_COMPAT,
    artifact: HTML_FILENAME,
    artifactSha256: htmlSha,
    artifactSizeBytes: htmlSize,
    evidenceSource: "none (default NOT_RUN — pass --evidence <path> bound to exact version/htmlBytes/htmlSha256)",
    rows: [
      {
        browser: "Google Chrome (Headless CDP, fresh profile)",
        os: "macOS (arm64)",
        runMode: "file:// offline cold start (inline Blob Worker)",
        saveMode: "blob-download-bounded",
        maxTestedBytes: null,
        status: "NOT_RUN",
        notes: "No verified evidence bound to this exact HTML SHA-256 yet.",
      },
      {
        browser: "Microsoft Edge (Headless CDP, fresh profile)",
        os: "macOS (arm64)",
        runMode: "file:// offline cold start (inline Blob Worker)",
        saveMode: "blob-download-bounded",
        maxTestedBytes: null,
        status: "NOT_RUN",
        notes: "No verified evidence bound to this exact HTML SHA-256 yet.",
      },
      {
        browser: "Google Chrome / Microsoft Edge (Desktop GUI, interactive save dialog)",
        os: "macOS",
        runMode: "file:// offline cold start",
        saveMode: "blob-download-bounded",
        maxTestedBytes: null,
        status: "NOT_RUN",
        notes: "Interactive desktop GUI download prompt verification not run; direct filesystem streaming save is disabled in 1.0.0-rc.1 (no-atomic-exclusive-create).",
      },
      {
        browser: "Microsoft Edge (Desktop)",
        os: "Windows",
        runMode: "file:// offline cold start",
        saveMode: "blob-download-bounded",
        maxTestedBytes: null,
        status: "NOT_RUN",
        notes: "Not tested on Windows; direct filesystem streaming save is disabled in 1.0.0-rc.1 (no-atomic-exclusive-create).",
      },
      {
        browser: "Safari (Desktop)",
        os: "macOS",
        runMode: "file:// offline cold start",
        saveMode: "blob-download-bounded",
        maxTestedBytes: null,
        status: "NOT_RUN",
        notes: "Not tested yet.",
      },
      {
        browser: "Firefox (Desktop)",
        os: "macOS / Windows / Linux",
        runMode: "file:// offline cold start",
        saveMode: "blob-download-bounded",
        maxTestedBytes: null,
        status: "NOT_RUN",
        notes: "Not tested yet.",
      },
      {
        browser: "Chrome (Android Emulator / Device)",
        os: "Android",
        runMode: "online / downloaded local file",
        saveMode: "blob-download-bounded",
        maxTestedBytes: null,
        status: "NOT_RUN",
        notes: "Mobile browser execution not verified.",
      },
      {
        browser: "Safari (iOS)",
        os: "iOS",
        runMode: "online / Files app",
        saveMode: "blob-download-bounded",
        maxTestedBytes: null,
        status: "NOT_RUN",
        notes: "No iOS test device authorized.",
      },
    ],
  };
}

function parseEvidenceArg(argv) {
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--evidence") {
      if (i + 1 >= argv.length || !argv[i + 1]) {
        throw new Error("--evidence requires a path to a JSON evidence file");
      }
      return resolve(argv[i + 1]);
    }
    if (arg.startsWith("--evidence=")) {
      const value = arg.slice("--evidence=".length);
      if (!value) throw new Error("--evidence= requires a non-empty path");
      return resolve(value);
    }
  }
  return null;
}

const VALID_COMPAT_STATUSES = new Set(["PASS", "FAIL", "BLOCKED", "NOT_RUN"]);

function buildVerifiedCompatibilityMatrix(evidencePath, htmlSha, htmlSize) {
  const raw = readFileSync(evidencePath, "utf8");
  const evidence = JSON.parse(raw);

  if (!evidence || typeof evidence !== "object") {
    throw new Error(`Invalid evidence JSON in ${evidencePath}`);
  }
  if (evidence.version !== TOOL_VERSION) {
    throw new Error(
      `Refusing stale evidence: version mismatch (evidence=${String(evidence.version)}, built=${TOOL_VERSION})`,
    );
  }
  if (evidence.htmlBytes !== htmlSize) {
    throw new Error(
      `Refusing stale evidence: htmlBytes mismatch (evidence=${String(evidence.htmlBytes)}, built=${htmlSize})`,
    );
  }
  if (
    typeof evidence.htmlSha256 !== "string" ||
    evidence.htmlSha256.toLowerCase() !== htmlSha.toLowerCase()
  ) {
    throw new Error(
      `Refusing stale evidence: htmlSha256 mismatch (evidence=${String(evidence.htmlSha256)}, built=${htmlSha})`,
    );
  }
  if (!Array.isArray(evidence.rows) || evidence.rows.length === 0) {
    throw new Error("Evidence JSON must include a non-empty rows array");
  }

  const rows = evidence.rows.map((row, idx) => {
    if (!row || typeof row !== "object") {
      throw new Error(`Invalid evidence row at index ${idx}`);
    }
    if (!VALID_COMPAT_STATUSES.has(row.status)) {
      throw new Error(`Invalid status "${String(row.status)}" in evidence row ${idx}`);
    }
    for (const field of ["browser", "os", "runMode", "saveMode"]) {
      if (typeof row[field] !== "string" || row[field].length === 0) {
        throw new Error(`Missing required string field "${field}" in evidence row ${idx}`);
      }
    }
    const maxTestedBytes =
      row.status === "NOT_RUN"
        ? null
        : row.maxTestedBytes === null ||
            (typeof row.maxTestedBytes === "number" && Number.isSafeInteger(row.maxTestedBytes) && row.maxTestedBytes >= 0)
          ? row.maxTestedBytes
          : (() => {
              throw new Error(`Invalid maxTestedBytes in evidence row ${idx}`);
            })();
    return {
      browser: row.browser,
      os: row.os,
      runMode: row.runMode,
      saveMode: row.saveMode,
      maxTestedBytes,
      status: row.status,
      notes: typeof row.notes === "string" ? row.notes : "",
    };
  });

  return {
    toolId: TOOL_ID,
    version: TOOL_VERSION,
    format: FORMAT_COMPAT,
    artifact: HTML_FILENAME,
    artifactSha256: htmlSha,
    artifactSizeBytes: htmlSize,
    evidenceSource: "verified --evidence input matching exact version, htmlBytes, and htmlSha256",
    rows,
  };
}

async function main() {
  mkdirSync(DIST_DIR, { recursive: true });

  const uiEntry = join(SRC_ROOT, "ui", "app.js");
  const workerEntry = join(SRC_ROOT, "worker", "v1Worker.js");
  const cssPath = join(SRC_ROOT, "ui", "styles.css");

  const css = readFileSync(cssPath, "utf8").trim();
  const mainBundle = buildBundleScript(uiEntry);

  let workerBundle = "";
  if (existsSync(workerEntry)) {
    workerBundle = buildBundleScript(workerEntry);
    // Syntax check generated worker bundle before emitting HTML
    new Function(workerBundle);
  }
  // Syntax check generated main bundle before emitting HTML
  new Function(mainBundle);

  // Verify all i18n keys referenced in UI files exist in both zh-CN and en dictionaries
  const i18nMod = await import(pathToFileURL(join(SRC_ROOT, "ui", "i18n.js")).href);
  assertI18nKeysPresent(i18nMod.MESSAGES);

  // Pre-render static zh-CN HTML shell so the file has full accessible DOM before JS runs
  const templateMod = await import(pathToFileURL(join(SRC_ROOT, "ui", "template.js")).href);
  const initialBody = templateMod.renderAppShell("zh-CN");

  const csp = [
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
  ].join("; ");

  const workerLoaderLine = workerBundle
    ? `window.__APATE_WORKER_SOURCE__ = ${escapeJsonForInlineScript(workerBundle)};`
    : `window.__APATE_WORKER_SOURCE__ = null;`;

  const html = `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="${csp}">
  <meta name="color-scheme" content="dark">
  <title>Apate V1 离线还原器</title>
  <style>
${css}
  </style>
</head>
<body>
  <div id="app-root">
${initialBody}
  </div>
  <script>
${workerLoaderLine}
  </script>
  <script>
${escapeJsBodyForInlineScript(mainBundle)}
  </script>
</body>
</html>
`;

  assertNoForbiddenPatterns(HTML_FILENAME, html);

  const htmlPath = join(DIST_DIR, HTML_FILENAME);
  writeFileSync(htmlPath, html, "utf8");
  const htmlBytes = readFileSync(htmlPath);
  const htmlSize = htmlBytes.length;
  const htmlSha = sha256Hex(htmlBytes);

  const evidencePath = parseEvidenceArg(process.argv.slice(2));
  const compatPath = join(DIST_DIR, "compatibility.json");
  // P1-02-EVID-01: Never carry forward stale compatibility.json from disk.
  // Without --evidence, always emit a clean all-NOT_RUN matrix bound to the new HTML.
  // With --evidence, strictly verify version, htmlBytes, and htmlSha256 match exactly.
  const compatMatrix = evidencePath
    ? buildVerifiedCompatibilityMatrix(evidencePath, htmlSha, htmlSize)
    : defaultCompatibilityMatrix(htmlSha, htmlSize);
  writeFileSync(compatPath, JSON.stringify(compatMatrix, null, 2) + "\n", "utf8");

  const manifest = {
    toolId: TOOL_ID,
    version: TOOL_VERSION,
    format: FORMAT_COMPAT,
    artifact: HTML_FILENAME,
    sizeBytes: htmlSize,
    sha256: htmlSha,
    offlineSelfContained: true,
    externalDependencies: 0,
    maxBlobFallbackBytes: 256 * 1024 * 1024,
    notes: [
      "Legacy V1 is file disguise, not cryptographic encryption, and carries no built-in full-file original digest.",
      "Single-layer reveal only; bounded Blob download (<= 256 MiB) is the sole active delivery path; direct filesystem write/delete APIs are disabled in 1.0.0-rc.1.",
      "Zero external scripts, styles, fonts, telemetry, or network calls.",
      "Release candidate build; check compatibility.json for exact tested environments and NOT_RUN items.",
    ],
  };

  const manifestPath = join(DIST_DIR, "manifest.json");
  writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n", "utf8");

  const sumTargets = [
    HTML_FILENAME,
    "manifest.json",
    "README-zh-CN.md",
    "README-en.md",
    "compatibility.json",
  ];

  const sumLines = [];
  for (const name of sumTargets) {
    const p = join(DIST_DIR, name);
    if (!existsSync(p)) {
      throw new Error(`Expected deliverable file missing for SHA256SUMS: ${p}`);
    }
    const content = readFileSync(p);
    sumLines.push(`${sha256Hex(content)}  ${name}`);
  }
  const sumsPath = join(DIST_DIR, "SHA256SUMS");
  writeFileSync(sumsPath, sumLines.join("\n") + "\n", "utf8");

  const st = statSync(htmlPath);
  console.log(`Built ${htmlPath}`);
  console.log(`Size: ${st.size} bytes`);
  console.log(`SHA-256: ${htmlSha}`);
  console.log(`Manifest: ${manifestPath}`);
  console.log(`SHA256SUMS: ${sumsPath}`);
}

function isEntrypoint() {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(resolve(process.argv[1])) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
  }
}

if (isEntrypoint()) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
