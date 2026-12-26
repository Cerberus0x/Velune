import { MESSAGES, normalizeLang, t } from "./i18n.js";

const UNITS = ["B", "KiB", "MiB", "GiB", "TiB"];

export function formatExactCount(value) {
  if (typeof value === "bigint") {
    return value.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  }
  const n = Number(value);
  if (!Number.isFinite(n)) return String(value);
  return Math.trunc(n).toLocaleString("en-US");
}

export function formatHumanBytes(value) {
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0) return String(value);
  if (n < 1024) return `${n} B`;
  let unitIndex = 0;
  let scaled = n;
  while (scaled >= 1024 && unitIndex < UNITS.length - 1) {
    scaled /= 1024;
    unitIndex += 1;
  }
  const digits = scaled >= 100 ? 1 : 2;
  return `${scaled.toFixed(digits)} ${UNITS[unitIndex]}`;
}

export function formatBytesWithExact(lang, value) {
  const n = Number(value);
  const exact = formatExactCount(value);
  if (n < 1024) {
    return t(lang, "bytesExactOnly", { count: exact });
  }
  const sep = normalizeLang(lang) === "en" ? " " : "";
  return `${formatHumanBytes(value)}${sep}${t(lang, "unitExact", { count: exact })}`;
}

export function formatMaskName(lang, maskId) {
  const dict = MESSAGES[normalizeLang(lang)] || MESSAGES["zh-CN"];
  if (!maskId) return dict.maskNone;
  return dict.maskNames[maskId] || maskId;
}

export function formatSaveMode(lang, capabilities) {
  const limitMiB = capabilities && typeof capabilities.maxBlobFallbackBytes === "number"
    ? Math.round(capabilities.maxBlobFallbackBytes / (1024 * 1024))
    : 256;
  return t(lang, "envSaveModeBlob", { limit: limitMiB });
}

export function formatEffectiveSaveMode(lang, effectiveSave) {
  if (!effectiveSave) return formatSaveMode(lang, null);
  const limitMiB = Math.round(effectiveSave.maxBlobFallbackBytes / (1024 * 1024));
  return t(lang, "envSaveModeBlob", { limit: limitMiB });
}

export function formatCleanupErrorSummary({ abortError, removeError, cleanupError }) {
  const parts = [];
  if (abortError) parts.push(`abort: ${abortError}`);
  if (removeError) parts.push(`remove: ${removeError}`);
  if (parts.length > 0) return parts.join("; ");
  if (cleanupError) return cleanupError;
  return null;
}

export function formatEngineStatus(lang, engine) {
  if (!engine || engine.mode === "pending") {
    return t(lang, "envEnginePending");
  }
  if (engine.mode === "worker") {
    return t(lang, "envEngineWorker");
  }
  let reasonKey = "envEngineFallbackReasonRuntime";
  if (engine.reason === "blocked") reasonKey = "envEngineFallbackReasonBlocked";
  else if (engine.reason === "unavailable") reasonKey = "envEngineFallbackReasonUnavailable";
  return t(lang, "envEngineMain", { reason: t(lang, reasonKey) });
}

export function formatErrorCodeMessage(lang, code, fallbackDetail) {
  const dict = MESSAGES[normalizeLang(lang)] || MESSAGES["zh-CN"];
  if (code && dict.errorCodes && dict.errorCodes[code]) {
    return dict.errorCodes[code];
  }
  if (fallbackDetail && typeof fallbackDetail === "string") {
    return fallbackDetail;
  }
  return dict.errorInspectFallback;
}

export function formatProgressPhase(lang, phase) {
  const p = String(phase || "").toLowerCase();
  if (p.includes("head") || p.includes("reverse")) return t(lang, "savingPhaseHead");
  if (p.includes("body") || p.includes("payload") || p.includes("copy") || p.includes("tail")) {
    return t(lang, "savingPhaseBody");
  }
  if (p.includes("final") || p.includes("hash") || p.includes("close") || p.includes("commit")) {
    return t(lang, "savingPhaseFinal");
  }
  return t(lang, "savingPhasePrepare");
}

export function isAbortLikeError(err) {
  if (!err) return false;
  if (err.name === "AbortError") return true;
  if (err.code === "ABORTED" || err.code === "ABORT_ERR") return true;
  return false;
}

export function extractErrorCode(err) {
  if (!err) return "READ_ERROR";
  if (typeof err === "object") {
    if (typeof err.code === "string" && err.code) return err.code;
    if (typeof err.messageKey === "string" && err.messageKey) return err.messageKey;
    if (err.name === "AbortError") return "ABORTED";
  }
  return "READ_ERROR";
}
