/**
 * Bounded Save-As I/O layer for Apate Legacy V1 offline browser restorer (P1-02-R5).
 *
 * Architecture decision (P1-02-R4 ruling §7):
 * - Direct browser filesystem streaming write/delete APIs lack atomic exclusive-create
 *   ownership guarantees in the File System Access specification, creating TOCTOU overwrite
 *   and cross-operation deletion risks. All direct filesystem write/delete paths are disabled
 *   and completely unreachable in R5.
 * - Sole active delivery path: bounded Blob download (`mode: 'blob-download-bounded'`, capped at
 *   `MAX_BLOB_FALLBACK_BYTES = 256 MiB`). The browser download manager creates an independent
 *   download artifact without truncating, overwriting, or deleting the source file or any
 *   concurrent output. Outputs exceeding the cap are rejected immediately before buffering with
 *   `EXCEEDS_BLOB_FALLBACK_LIMIT`.
 * - Explicit 5-stage lifecycle & cancellation classification (`classifySaveLifecycleOutcome`):
 *   tracks `creationRequested`, `creationConfirmed`, `writableOpened`, `abortCompleted`, and
 *   `removalConfirmed`, enforces `possible_leftover` + `cleanupVerified: false` whenever target
 *   creation is requested but unconfirmed, enforces `abortCompleted: false` whenever
 *   `writableOpened === false`, and strictly separates genuine user cancellation
 *   (`signal?.aborted === true`) from unexpected lower-layer `AbortError` failures.
 */

import {
  MAX_BLOB_FALLBACK_BYTES,
  SAVE_DELIVERY_STATUS,
  SAVE_ERROR_CODE as CORE_SAVE_ERROR_CODE,
} from "../core/constants.js";
import {
  LegacyV1Error,
  createAbortError,
  isAbortError,
  revealOneLayer as defaultRevealOneLayer,
  suggestRevealName,
} from "../core/v1.js";

export { MAX_BLOB_FALLBACK_BYTES, SAVE_DELIVERY_STATUS };

export const STREAMING_DISABLED_REASON = "no-atomic-exclusive-create";

export const SAVE_ERROR_CODE = Object.freeze({
  ...CORE_SAVE_ERROR_CODE,
  TARGET_ALREADY_EXISTS: "TARGET_ALREADY_EXISTS",
  TARGET_CHECK_FAILED: "TARGET_CHECK_FAILED",
  INVALID_TARGET_NAME: "INVALID_TARGET_NAME",
});

export const SAVE_TARGET_STATE = Object.freeze({
  NOT_CREATED: "not_created",
  CREATED_AND_REMOVED: "created_and_removed",
  POSSIBLE_LEFTOVER: "possible_leftover",
  WRITTEN_COMPLETE: "written_complete",
  DOWNLOAD_INITIATED: "download_initiated",
});

const OBJECT_URL_REVOKE_DELAY_MS = 60_000;
const CONTROL_CHAR_REGEX = /[\u0000-\u001f\u007f]/;

/**
 * Extract a concise human-readable error message from an arbitrary thrown value.
 * @param {unknown} err
 * @returns {string}
 */
function formatErrorDetail(err) {
  if (!err) {
    return "Unknown error";
  }
  if (typeof err === "object" && typeof err.message === "string" && err.message.length > 0) {
    return err.message;
  }
  return String(err);
}

/**
 * Create a structured Save-As error compatible with UI error code lookups.
 * @param {string} code
 * @param {string} messageKey
 * @param {string} message
 * @param {Record<string, unknown>} [details]
 * @returns {LegacyV1Error}
 */
function createSaveError(code, messageKey, message, details) {
  return new LegacyV1Error(code, messageKey, message, details);
}

/**
 * Build combined cleanupError string from abortError and removeError.
 * @param {string | null} abortError
 * @param {string | null} removeError
 * @returns {string | null}
 */
function combineCleanupErrors(abortError, removeError) {
  const parts = [];
  if (abortError) {
    parts.push(`abort: ${abortError}`);
  }
  if (removeError) {
    parts.push(`remove: ${removeError}`);
  }
  return parts.length > 0 ? parts.join("; ") : null;
}

/**
 * Pure deterministic lifecycle state classifier (P1-02-SAVE-02).
 * Maps the 5 explicit phase booleans plus cancellation/error flags into truthful,
 * non-contradictory outcome fields:
 *
 * - Rule 1: If `creationRequested === true` and `creationConfirmed === false`,
 *   forces `targetState: 'possible_leftover'` and `cleanupVerified: false` (never
 *   `not_created` and never `cancelKind: 'picker'`).
 * - Rule 2: If `writableOpened === false`, forces `abortCompleted: false` (never claims
 *   a writable stream was aborted).
 * - Rule 3: Genuine cancellation requires either `userCancelRequested === true` or
 *   (`pickerCancelled === true && !creationRequested && !writableOpened`). Any unexpected
 *   lower-layer `AbortError` when `userCancelRequested !== true` is strictly classified as
 *   `outcome: 'error'` with `errorCode: defaultErrorCode` (default `'WRITE_ERROR'`).
 *
 * @param {{
 *   creationRequested?: boolean,
 *   creationConfirmed?: boolean,
 *   writableOpened?: boolean,
 *   abortCompleted?: boolean,
 *   removalConfirmed?: boolean,
 *   deliveryInitiated?: boolean,
 *   writeCompleted?: boolean,
 *   pickerCancelled?: boolean,
 *   userCancelRequested?: boolean,
 *   abortError?: unknown,
 *   removeError?: unknown,
 *   error?: unknown,
 *   defaultErrorCode?: string,
 * }} [params]
 * @returns {{
 *   outcome: 'saved' | 'download-initiated' | 'cancelled' | 'error',
 *   targetState: 'not_created' | 'created_and_removed' | 'possible_leftover' | 'written_complete' | 'download_initiated',
 *   cleanupVerified: boolean,
 *   creationRequested: boolean,
 *   creationConfirmed: boolean,
 *   writableOpened: boolean,
 *   abortCompleted: boolean,
 *   removalConfirmed: boolean,
 *   abortError: string | null,
 *   removeError: string | null,
 *   cleanupError: string | null,
 *   cancelKind: 'picker' | 'user-cancel' | 'aborted' | null,
 *   errorCode: string | null,
 * }}
 */
export function classifySaveLifecycleOutcome(params = {}) {
  const input = params || {};
  const creationRequested = Boolean(input.creationRequested);
  const creationConfirmed = Boolean(input.creationConfirmed);
  const writableOpened = Boolean(input.writableOpened);
  // Rule 2: A writable stream that was never opened can never be reported as aborted.
  const abortCompleted = writableOpened ? Boolean(input.abortCompleted) : false;
  const removalConfirmed = Boolean(input.removalConfirmed);
  const userCancelRequested = Boolean(input.userCancelRequested);
  const pickerCancelled = Boolean(input.pickerCancelled);
  const abortError = input.abortError ? formatErrorDetail(input.abortError) : null;
  const removeError = input.removeError ? formatErrorDetail(input.removeError) : null;
  const cleanupError = combineCleanupErrors(abortError, removeError);
  const defaultErrorCode =
    typeof input.defaultErrorCode === "string" && input.defaultErrorCode.length > 0
      ? input.defaultErrorCode
      : SAVE_ERROR_CODE.WRITE_ERROR;

  const hasFailure = Boolean(input.error);
  const resolvedErrorCode = (() => {
    const errObj = input.error;
    if (
      errObj &&
      typeof errObj === "object" &&
      typeof errObj.code === "string" &&
      errObj.code.length > 0 &&
      errObj.code !== "ABORTED" &&
      errObj.code !== "ABORT_ERR"
    ) {
      return errObj.code;
    }
    return defaultErrorCode;
  })();

  // Rule 1a (contradictory creation evidence): creationConfirmed === true without
  // creationRequested === true is ALWAYS an invalid/contradictory state -> conservative error.
  if (!creationRequested && creationConfirmed) {
    return {
      outcome: "error",
      targetState: SAVE_TARGET_STATE.POSSIBLE_LEFTOVER,
      cleanupVerified: false,
      creationRequested: false,
      creationConfirmed: true,
      writableOpened,
      abortCompleted,
      removalConfirmed,
      abortError,
      removeError,
      cleanupError,
      cancelKind: null,
      errorCode: resolvedErrorCode,
    };
  }

  // Rule 1b (highest-priority invariant): when creation was requested but NOT confirmed,
  // ALWAYS report `possible_leftover` and `cleanupVerified: false`, regardless of any
  // contradictory completion/cleanup flags (never `saved`, `not_created`, or `picker` cancel).
  // Only classify as `cancelled` when explicit abort-exception evidence accompanies
  // `userCancelRequested === true`; pure flag mismatches without abort evidence always
  // report `outcome: "error"`.
  if (creationRequested && !creationConfirmed) {
    if (userCancelRequested && isAbortError(input.error)) {
      return {
        outcome: "cancelled",
        targetState: SAVE_TARGET_STATE.POSSIBLE_LEFTOVER,
        cleanupVerified: false,
        creationRequested: true,
        creationConfirmed: false,
        writableOpened,
        abortCompleted,
        removalConfirmed,
        abortError,
        removeError,
        cleanupError,
        cancelKind: writableOpened ? "aborted" : "user-cancel",
        errorCode: "ABORTED",
      };
    }

    return {
      outcome: "error",
      targetState: SAVE_TARGET_STATE.POSSIBLE_LEFTOVER,
      cleanupVerified: false,
      creationRequested: true,
      creationConfirmed: false,
      writableOpened,
      abortCompleted,
      removalConfirmed,
      abortError,
      removeError,
      cleanupError,
      cancelKind: null,
      errorCode: resolvedErrorCode,
    };
  }

  // Success paths (only when no error, no cancellation, no cleanup errors, AND strictly consistent phase evidence).
  if (
    !hasFailure &&
    !userCancelRequested &&
    !pickerCancelled &&
    abortError === null &&
    removeError === null
  ) {
    if (
      input.deliveryInitiated === true &&
      input.writeCompleted !== true &&
      !creationRequested &&
      !creationConfirmed &&
      !writableOpened &&
      !input.abortCompleted &&
      !removalConfirmed
    ) {
      return {
        outcome: "download-initiated",
        targetState: SAVE_TARGET_STATE.DOWNLOAD_INITIATED,
        cleanupVerified: true,
        creationRequested: false,
        creationConfirmed: false,
        writableOpened: false,
        abortCompleted: false,
        removalConfirmed: false,
        abortError: null,
        removeError: null,
        cleanupError: null,
        cancelKind: null,
        errorCode: null,
      };
    }
    if (
      input.writeCompleted === true &&
      input.deliveryInitiated !== true &&
      creationRequested &&
      creationConfirmed &&
      writableOpened &&
      !abortCompleted &&
      !removalConfirmed
    ) {
      return {
        outcome: "saved",
        targetState: SAVE_TARGET_STATE.WRITTEN_COMPLETE,
        cleanupVerified: true,
        creationRequested: true,
        creationConfirmed: true,
        writableOpened: true,
        abortCompleted: false,
        removalConfirmed: false,
        abortError: null,
        removeError: null,
        cleanupError: null,
        cancelKind: null,
        errorCode: null,
      };
    }
  }

  // Determine truthful targetState & cleanupVerified from the 5 explicit phase flags.
  let targetState;
  let cleanupVerified;

  if (!creationRequested) {
    targetState = SAVE_TARGET_STATE.NOT_CREATED;
    cleanupVerified = abortError === null && removeError === null;
  } else if (!creationConfirmed) {
    // Rule 1: Creation was requested but its result could not be confirmed -> possible_leftover.
    targetState = SAVE_TARGET_STATE.POSSIBLE_LEFTOVER;
    cleanupVerified = false;
  } else {
    const streamClean = !writableOpened || abortCompleted;
    if (removalConfirmed && streamClean && abortError === null && removeError === null) {
      targetState = SAVE_TARGET_STATE.CREATED_AND_REMOVED;
      cleanupVerified = true;
    } else {
      targetState = SAVE_TARGET_STATE.POSSIBLE_LEFTOVER;
      cleanupVerified = false;
    }
  }

  // Rule 3: Strictly separate genuine user/picker cancel from unexpected lower-layer AbortError.
  if (pickerCancelled && !creationRequested && !writableOpened) {
    return {
      outcome: "cancelled",
      targetState,
      cleanupVerified,
      creationRequested,
      creationConfirmed,
      writableOpened,
      abortCompleted,
      removalConfirmed,
      abortError,
      removeError,
      cleanupError,
      cancelKind: "picker",
      errorCode: "ABORTED",
    };
  }

  if (userCancelRequested) {
    const cancelKind = writableOpened ? "aborted" : "user-cancel";
    return {
      outcome: "cancelled",
      targetState,
      cleanupVerified,
      creationRequested,
      creationConfirmed,
      writableOpened,
      abortCompleted,
      removalConfirmed,
      abortError,
      removeError,
      cleanupError,
      cancelKind,
      errorCode: "ABORTED",
    };
  }

  // Failure path: even if `input.error` has name === 'AbortError' or code === 'ABORTED',
  // absence of `userCancelRequested === true` forbids classifying it as user cancellation.
  let errorCode = defaultErrorCode;
  const errObj = input.error;
  if (
    errObj &&
    typeof errObj === "object" &&
    typeof errObj.code === "string" &&
    errObj.code.length > 0 &&
    errObj.code !== "ABORTED" &&
    errObj.code !== "ABORT_ERR"
  ) {
    errorCode = errObj.code;
  }

  return {
    outcome: "error",
    targetState,
    cleanupVerified,
    creationRequested,
    creationConfirmed,
    writableOpened,
    abortCompleted,
    removalConfirmed,
    abortError,
    removeError,
    cleanupError,
    cancelKind: null,
    errorCode,
  };
}

/**
 * Attach classified lifecycle fields onto a thrown Error / AbortError / LegacyV1Error object.
 *
 * @template {object} T
 * @param {T} error
 * @param {ReturnType<typeof classifySaveLifecycleOutcome>} classified
 * @param {string} targetName
 * @returns {T}
 */
function attachLifecycleFields(error, classified, targetName) {
  if (error && typeof error === "object") {
    error.outcome = classified.outcome;
    error.targetState = classified.targetState;
    error.cleanupVerified = classified.cleanupVerified;
    error.cleanedUp = classified.cleanupVerified;
    error.creationRequested = classified.creationRequested;
    error.creationConfirmed = classified.creationConfirmed;
    error.writableOpened = classified.writableOpened;
    error.abortCompleted = classified.abortCompleted;
    error.removalConfirmed = classified.removalConfirmed;
    error.abortError = classified.abortError;
    error.removeError = classified.removeError;
    error.cleanupError = classified.cleanupError;
    error.targetName = typeof targetName === "string" ? targetName : "";
    error.noTargetCreated = classified.targetState === SAVE_TARGET_STATE.NOT_CREATED;
    if (classified.cancelKind !== null) {
      error.cancelKind = classified.cancelKind;
    }
  }
  return error;
}

/**
 * Validate a target filename before download.
 * Rejects empty strings, `.`, `..`, path separators (`/` or `\`), and ASCII control characters.
 *
 * @param {unknown} name
 * @returns {{ ok: true, name: string } | { ok: false, reason: string }}
 */
export function validateTargetFileName(name) {
  if (typeof name !== "string" || name.length === 0) {
    return { ok: false, reason: "Target filename cannot be empty." };
  }
  if (name === "." || name === "..") {
    return { ok: false, reason: "Target filename cannot be '.' or '..'." };
  }
  if (name.includes("/") || name.includes("\\")) {
    return { ok: false, reason: "Target filename cannot contain path separators ('/' or '\\\\')." };
  }
  if (CONTROL_CHAR_REGEX.test(name)) {
    return { ok: false, reason: "Target filename cannot contain control characters." };
  }
  return { ok: true, name };
}

/**
 * Determine whether `sourceHandle` exposes `isSameEntry`.
 * Retained for source capability reporting; R5 does not perform direct filesystem writes.
 *
 * @param {unknown} sourceHandle
 * @returns {boolean}
 */
export function hasVerifiableSourceHandle(sourceHandle) {
  return Boolean(sourceHandle && typeof sourceHandle.isSameEntry === "function");
}

/**
 * Detect Save-As capabilities for P1-02-R5.
 * Direct browser filesystem streaming is unconditionally disabled because current browser
 * filesystem APIs lack atomic exclusive-create ownership guarantees.
 *
 * @param {Record<string, any>} [_env]
 * @returns {{
 *   supportsStreamingSave: false,
 *   supportsDirectoryStream: false,
 *   streamingDisabledReason: 'no-atomic-exclusive-create',
 *   maxBlobFallbackBytes: number,
 *   mode: 'blob-download-bounded',
 * }}
 */
export function detectSaveCapabilities(_env = globalThis) {
  return {
    supportsStreamingSave: false,
    supportsDirectoryStream: false,
    streamingDisabledReason: STREAMING_DISABLED_REASON,
    maxBlobFallbackBytes: MAX_BLOB_FALLBACK_BYTES,
    mode: "blob-download-bounded",
  };
}

/**
 * Resolve the effective Save-As mode for a specific selected file.
 * Always resolves to `blob-download-bounded` (capped at `MAX_BLOB_FALLBACK_BYTES` = 256 MiB)
 * regardless of browser APIs or source handle presence.
 *
 * @param {{
 *   capabilities?: { maxBlobFallbackBytes?: number },
 *   sourceHandle?: FileSystemFileHandle | null,
 *   originalLength?: number | null,
 *   maxBlobFallbackBytes?: number,
 * }} [params]
 * @returns {{
 *   mode: 'blob-download-bounded',
 *   supportsStreamingSave: false,
 *   supportsDirectoryStream: false,
 *   browserSupportsStreaming: false,
 *   browserSupportsDirectoryStream: false,
 *   streamingDisabledReason: 'no-atomic-exclusive-create',
 *   sourceHandleVerifiable: boolean,
 *   sourceHandleStatus: 'verifiable' | 'missing' | 'missing-is-same-entry',
 *   downgradedFromStreaming: false,
 *   reason: 'bounded-blob-only',
 *   maxBlobFallbackBytes: number,
 *   exceedsBlobFallbackLimit: boolean,
 *   canSave: boolean,
 * }}
 */
export function resolveEffectiveSaveMode(params = {}) {
  const {
    capabilities,
    sourceHandle = null,
    originalLength = null,
    maxBlobFallbackBytes,
  } = params || {};

  const rawCapBytes =
    typeof maxBlobFallbackBytes === "number" &&
    Number.isFinite(maxBlobFallbackBytes) &&
    maxBlobFallbackBytes >= 0
      ? maxBlobFallbackBytes
      : typeof capabilities?.maxBlobFallbackBytes === "number" &&
          Number.isFinite(capabilities.maxBlobFallbackBytes) &&
          capabilities.maxBlobFallbackBytes >= 0
        ? capabilities.maxBlobFallbackBytes
        : MAX_BLOB_FALLBACK_BYTES;
  // Only allow tightening the cap downward; never exceed MAX_BLOB_FALLBACK_BYTES (256 MiB).
  const capBytes = Math.min(rawCapBytes, MAX_BLOB_FALLBACK_BYTES);

  const sourceHandlePresent = Boolean(sourceHandle);
  const sourceHandleVerifiable = hasVerifiableSourceHandle(sourceHandle);
  const sourceHandleStatus = !sourceHandlePresent
    ? "missing"
    : sourceHandleVerifiable
      ? "verifiable"
      : "missing-is-same-entry";

  const exceedsBlobFallbackLimit =
    typeof originalLength === "number" &&
    Number.isFinite(originalLength) &&
    originalLength > capBytes;

  return {
    mode: "blob-download-bounded",
    supportsStreamingSave: false,
    supportsDirectoryStream: false,
    browserSupportsStreaming: false,
    browserSupportsDirectoryStream: false,
    streamingDisabledReason: STREAMING_DISABLED_REASON,
    sourceHandleVerifiable,
    sourceHandleStatus,
    downgradedFromStreaming: false,
    reason: "bounded-blob-only",
    maxBlobFallbackBytes: capBytes,
    exceedsBlobFallbackLimit,
    canSave: !exceedsBlobFallbackLimit,
  };
}

/**
 * Determine whether a download trigger return value explicitly indicates failure/blocking.
 * @param {unknown} outcome
 * @returns {boolean}
 */
function isDownloadExplicitlyBlocked(outcome) {
  return (
    outcome === false ||
    Boolean(outcome && typeof outcome === "object" && outcome.initiated === false)
  );
}

/**
 * Create a DOWNLOAD_BLOCKED error decorated with truthful non-created lifecycle fields.
 * @param {string} message
 * @param {string} targetName
 * @param {Record<string, unknown>} [details]
 * @returns {LegacyV1Error}
 */
function makeDownloadBlockedError(message, targetName, details) {
  const err = createSaveError(
    SAVE_ERROR_CODE.DOWNLOAD_BLOCKED,
    "errorCodes.DOWNLOAD_BLOCKED",
    message,
    details,
  );
  const classified = classifySaveLifecycleOutcome({
    creationRequested: false,
    creationConfirmed: false,
    writableOpened: false,
    abortCompleted: false,
    removalConfirmed: false,
    userCancelRequested: false,
    error: err,
    defaultErrorCode: SAVE_ERROR_CODE.DOWNLOAD_BLOCKED,
  });
  return attachLifecycleFields(err, classified, targetName);
}

/**
 * Trigger a browser file download for a Blob without ever auto-opening it.
 * Detects thrown exceptions, explicit `false`/`{ initiated: false }` outcomes, and
 * `defaultPrevented` click interception, rejecting with `DOWNLOAD_BLOCKED`.
 *
 * @param {Blob} blob
 * @param {string} filename
 * @param {Record<string, any>} env
 */
function triggerBlobDownload(blob, filename, env) {
  const doc = env?.document;
  const urlApi = env?.URL || globalThis.URL;
  if (
    !doc ||
    typeof doc.createElement !== "function" ||
    !urlApi ||
    typeof urlApi.createObjectURL !== "function"
  ) {
    throw makeDownloadBlockedError(
      "Browser download APIs (document / URL.createObjectURL) are unavailable.",
      filename,
    );
  }

  let objectUrl;
  try {
    objectUrl = urlApi.createObjectURL(blob);
  } catch (urlErr) {
    throw makeDownloadBlockedError(
      `Failed to create object URL for download: ${formatErrorDetail(urlErr)}`,
      filename,
      { causeMessage: formatErrorDetail(urlErr) },
    );
  }

  const revokeNow = () => {
    if (typeof urlApi.revokeObjectURL === "function") {
      try {
        urlApi.revokeObjectURL(objectUrl);
      } catch {
        // Best-effort cleanup of Blob URL.
      }
    }
  };

  let anchor;
  try {
    anchor = doc.createElement("a");
  } catch (elErr) {
    revokeNow();
    throw makeDownloadBlockedError(
      `Failed to create download anchor: ${formatErrorDetail(elErr)}`,
      filename,
      { causeMessage: formatErrorDetail(elErr) },
    );
  }

  if (!anchor || typeof anchor.click !== "function") {
    revokeNow();
    throw makeDownloadBlockedError(
      "Download anchor does not provide a callable click() method.",
      filename,
    );
  }

  anchor.href = objectUrl;
  anchor.download = filename;
  anchor.rel = "noopener noreferrer";
  if (anchor.style) {
    anchor.style.display = "none";
  }

  const parent = doc.body || doc.documentElement;
  if (parent && typeof parent.appendChild === "function") {
    parent.appendChild(anchor);
  }

  let clickPrevented = false;
  const detectPrevented = (ev) => {
    if (ev && ev.target === anchor && ev.defaultPrevented === true) {
      clickPrevented = true;
    }
  };

  const listenerCleanups = [];
  const registerListener = (target, capture) => {
    if (target && typeof target.addEventListener === "function") {
      try {
        target.addEventListener("click", detectPrevented, capture);
        listenerCleanups.push(() => {
          if (typeof target.removeEventListener === "function") {
            try {
              target.removeEventListener("click", detectPrevented, capture);
            } catch {
              // Best-effort listener cleanup.
            }
          }
        });
      } catch {
        // Ignore non-standard mock targets.
      }
    }
  };

  registerListener(anchor, false);
  if (doc !== anchor) {
    registerListener(doc, true);
    registerListener(doc, false);
  }
  if (env && env !== doc && env !== anchor) {
    registerListener(env, false);
  }

  let initiated = false;
  try {
    const clickOutcome = anchor.click();
    if (isDownloadExplicitlyBlocked(clickOutcome) || clickPrevented) {
      throw makeDownloadBlockedError(
        clickPrevented
          ? "Browser download click was intercepted (defaultPrevented)."
          : "Browser download click did not initiate a download.",
        filename,
      );
    }
    initiated = true;
  } catch (clickErr) {
    if (clickErr instanceof LegacyV1Error && clickErr.code === SAVE_ERROR_CODE.DOWNLOAD_BLOCKED) {
      throw clickErr;
    }
    throw makeDownloadBlockedError(
      `Browser download failed to start: ${formatErrorDetail(clickErr)}`,
      filename,
      { causeMessage: formatErrorDetail(clickErr) },
    );
  } finally {
    for (const detach of listenerCleanups) {
      detach();
    }
    if (parent && typeof parent.removeChild === "function" && anchor.parentNode === parent) {
      parent.removeChild(anchor);
    } else if (typeof anchor.remove === "function") {
      anchor.remove();
    }
    if (!initiated) {
      revokeNow();
    } else if (typeof urlApi.revokeObjectURL === "function") {
      const schedule = typeof env.setTimeout === "function" ? env.setTimeout : setTimeout;
      schedule(revokeNow, OBJECT_URL_REVOKE_DELAY_MS);
    }
  }
}

/**
 * Reveal strictly ONE Legacy V1 layer and deliver it via bounded Blob download
 * (`mode: 'blob-download-bounded'`, capped at `MAX_BLOB_FALLBACK_BYTES` = 256 MiB).
 * Never mutates, truncates, overwrites, or deletes the source file or any existing disk file.
 *
 * @param {{
 *   source: { size: number, name?: string, readRange: (offset: number, length: number) => Promise<Uint8Array> },
 *   sourceHandle?: FileSystemFileHandle | null,
 *   inspection: {
 *     ok: true,
 *     fileSize: number,
 *     maskLength: number,
 *     originalLength: number,
 *     savedHeadLength: number,
 *     tailStart: number,
 *     confidence: 'KNOWN_MASK' | 'STRUCTURE_ONLY',
 *     recognizedMask: string | null,
 *     suggestedOutputName?: string,
 *   },
 *   suggestedName?: string,
 *   signal?: AbortSignal,
 *   onProgress?: (progress: { bytesWritten: number, totalBytes: number, phase: string }) => void,
 *   revealOneLayer?: typeof defaultRevealOneLayer,
 *   env?: Record<string, any>,
 *   maxBlobFallbackBytes?: number,
 *   onTriggerDownload?: (blob: Blob, filename: string) => unknown,
 * }} params
 * @returns {Promise<{
 *   ok: true,
 *   outcome: 'download-initiated',
 *   mode: 'blob-download-bounded',
 *   deliveryStatus: 'download-initiated',
 *   targetState: 'download_initiated',
 *   cleanupVerified: true,
 *   cleanedUp: true,
 *   abortError: null,
 *   removeError: null,
 *   cleanupError: null,
 *   creationRequested: false,
 *   creationConfirmed: false,
 *   writableOpened: false,
 *   abortCompleted: false,
 *   removalConfirmed: false,
 *   targetName: string,
 *   outputName: string,
 *   nameSource: 'browser-managed',
 *   bytesWritten: number,
 *   outputSha256: string,
 *   downgradedFromStreaming: false,
 *   streamingDisabledReason: 'no-atomic-exclusive-create',
 * }>}
 */
export async function pickAndSaveReveal(params) {
  const {
    source,
    sourceHandle = null,
    inspection,
    suggestedName: rawSuggestedName,
    signal,
    onProgress,
    revealOneLayer = defaultRevealOneLayer,
    env = globalThis,
    maxBlobFallbackBytes = MAX_BLOB_FALLBACK_BYTES,
    onTriggerDownload,
  } = params || {};

  const hasExplicitSuggestedName = typeof rawSuggestedName === "string";
  const targetName = hasExplicitSuggestedName
    ? rawSuggestedName
    : inspection?.suggestedOutputName || suggestRevealName(source?.name || "");

  if (!inspection || inspection.ok !== true) {
    const err = createSaveError(
      "INVALID_LAYOUT",
      "errorCodes.INVALID_LAYOUT",
      "Valid Legacy V1 inspection result is required before saving",
    );
    const classified = classifySaveLifecycleOutcome({
      creationRequested: false,
      creationConfirmed: false,
      writableOpened: false,
      abortCompleted: false,
      removalConfirmed: false,
      userCancelRequested: false,
      error: err,
      defaultErrorCode: "INVALID_LAYOUT",
    });
    throw attachLifecycleFields(err, classified, targetName);
  }

  const nameCheck = validateTargetFileName(targetName);
  if (!nameCheck.ok) {
    const err = createSaveError(
      SAVE_ERROR_CODE.INVALID_TARGET_NAME,
      "errorCodes.INVALID_TARGET_NAME",
      nameCheck.reason,
      { targetName },
    );
    const classified = classifySaveLifecycleOutcome({
      creationRequested: false,
      creationConfirmed: false,
      writableOpened: false,
      abortCompleted: false,
      removalConfirmed: false,
      userCancelRequested: false,
      error: err,
      defaultErrorCode: SAVE_ERROR_CODE.INVALID_TARGET_NAME,
    });
    throw attachLifecycleFields(err, classified, targetName);
  }

  if (signal && signal.aborted === true) {
    const abortErr = createAbortError("Save cancelled by user before starting");
    const classified = classifySaveLifecycleOutcome({
      creationRequested: false,
      creationConfirmed: false,
      writableOpened: false,
      abortCompleted: false,
      removalConfirmed: false,
      userCancelRequested: true,
      error: abortErr,
    });
    throw attachLifecycleFields(abortErr, classified, targetName);
  }

  const capabilities = detectSaveCapabilities(env);
  const effectiveSave = resolveEffectiveSaveMode({
    capabilities,
    sourceHandle,
    originalLength: inspection.originalLength,
    maxBlobFallbackBytes,
  });

  if (inspection.originalLength > effectiveSave.maxBlobFallbackBytes) {
    const limitErr = createSaveError(
      SAVE_ERROR_CODE.EXCEEDS_BLOB_FALLBACK_LIMIT,
      "errorCodes.EXCEEDS_BLOB_FALLBACK_LIMIT",
      `Estimated output (${inspection.originalLength} bytes) exceeds bounded browser download limit (${effectiveSave.maxBlobFallbackBytes} bytes). Use a desktop CLI alternative for larger files.`,
      {
        originalLength: inspection.originalLength,
        maxBlobFallbackBytes: effectiveSave.maxBlobFallbackBytes,
        reason: effectiveSave.reason,
        streamingDisabledReason: STREAMING_DISABLED_REASON,
        downgradedFromStreaming: false,
        sourceHandleStatus: effectiveSave.sourceHandleStatus,
      },
    );
    limitErr.reason = effectiveSave.reason;
    const classified = classifySaveLifecycleOutcome({
      creationRequested: false,
      creationConfirmed: false,
      writableOpened: false,
      abortCompleted: false,
      removalConfirmed: false,
      userCancelRequested: false,
      error: limitErr,
      defaultErrorCode: SAVE_ERROR_CODE.EXCEEDS_BLOB_FALLBACK_LIMIT,
    });
    throw attachLifecycleFields(limitErr, classified, targetName);
  }

  const chunks = [];
  let bufferedBytes = 0;

  const sink = {
    write(chunk) {
      bufferedBytes += chunk.byteLength;
      if (bufferedBytes > effectiveSave.maxBlobFallbackBytes) {
        chunks.length = 0;
        const capErr = createSaveError(
          SAVE_ERROR_CODE.EXCEEDS_BLOB_FALLBACK_LIMIT,
          "errorCodes.EXCEEDS_BLOB_FALLBACK_LIMIT",
          `Buffered output (${bufferedBytes} bytes) exceeded bounded browser download limit (${effectiveSave.maxBlobFallbackBytes} bytes).`,
          {
            bufferedBytes,
            maxBlobFallbackBytes: effectiveSave.maxBlobFallbackBytes,
            reason: effectiveSave.reason,
            streamingDisabledReason: STREAMING_DISABLED_REASON,
            downgradedFromStreaming: false,
            sourceHandleStatus: effectiveSave.sourceHandleStatus,
          },
        );
        capErr.reason = effectiveSave.reason;
        throw capErr;
      }
      chunks.push(chunk);
    },
  };

  let result;
  try {
    result = await revealOneLayer(source, inspection, sink, { signal, onProgress });
    if (signal && signal.aborted === true) {
      throw createAbortError("Reveal cancelled by user before creating Blob download");
    }
  } catch (error) {
    chunks.length = 0;
    const userCancelRequested = Boolean(signal && signal.aborted === true);
    const classified = classifySaveLifecycleOutcome({
      creationRequested: false,
      creationConfirmed: false,
      writableOpened: false,
      abortCompleted: false,
      removalConfirmed: false,
      userCancelRequested,
      error,
      defaultErrorCode: SAVE_ERROR_CODE.WRITE_ERROR,
    });

    if (classified.outcome === "cancelled") {
      const abortErr = createAbortError("Reveal cancelled; in-memory chunks discarded");
      throw attachLifecycleFields(abortErr, classified, targetName);
    }

    // Never misclassify an unexpected lower-layer AbortError as user cancellation.
    const failureError =
      error instanceof LegacyV1Error && !isAbortError(error)
        ? error
        : createSaveError(
            classified.errorCode || SAVE_ERROR_CODE.WRITE_ERROR,
            `errorCodes.${classified.errorCode || SAVE_ERROR_CODE.WRITE_ERROR}`,
            formatErrorDetail(error),
            {
              detail: formatErrorDetail(error),
              causeMessage: formatErrorDetail(error),
              unexpectedAbort: isAbortError(error),
            },
          );
    if (failureError !== error) {
      failureError.cause = error;
    }
    throw attachLifecycleFields(failureError, classified, targetName);
  }

  const BlobCtor = env?.Blob || globalThis.Blob;
  const blob = new BlobCtor(chunks, { type: "application/octet-stream" });
  chunks.length = 0;

  if (signal && signal.aborted === true) {
    const abortErr = createAbortError("Reveal cancelled by user before initiating download");
    const classified = classifySaveLifecycleOutcome({
      creationRequested: false,
      creationConfirmed: false,
      writableOpened: false,
      abortCompleted: false,
      removalConfirmed: false,
      userCancelRequested: true,
      error: abortErr,
    });
    throw attachLifecycleFields(abortErr, classified, targetName);
  }

  if (typeof onTriggerDownload === "function") {
    let triggerOutcome;
    try {
      triggerOutcome = await onTriggerDownload(blob, targetName);
    } catch (downloadErr) {
      if (
        downloadErr instanceof LegacyV1Error &&
        downloadErr.code === SAVE_ERROR_CODE.DOWNLOAD_BLOCKED
      ) {
        const classified = classifySaveLifecycleOutcome({
          creationRequested: false,
          creationConfirmed: false,
          writableOpened: false,
          abortCompleted: false,
          removalConfirmed: false,
          userCancelRequested: false,
          error: downloadErr,
          defaultErrorCode: SAVE_ERROR_CODE.DOWNLOAD_BLOCKED,
        });
        throw attachLifecycleFields(downloadErr, classified, targetName);
      }
      throw makeDownloadBlockedError(
        `Browser download failed to start: ${formatErrorDetail(downloadErr)}`,
        targetName,
        { causeMessage: formatErrorDetail(downloadErr) },
      );
    }
    if (isDownloadExplicitlyBlocked(triggerOutcome)) {
      throw makeDownloadBlockedError(
        "Browser download was blocked or did not initiate.",
        targetName,
      );
    }
  } else {
    triggerBlobDownload(blob, targetName, env);
  }

  const successState = classifySaveLifecycleOutcome({
    creationRequested: false,
    creationConfirmed: false,
    writableOpened: false,
    abortCompleted: false,
    removalConfirmed: false,
    deliveryInitiated: true,
  });

  return {
    ok: true,
    outcome: successState.outcome,
    mode: "blob-download-bounded",
    deliveryStatus: SAVE_DELIVERY_STATUS.DOWNLOAD_INITIATED,
    targetState: successState.targetState,
    cleanupVerified: successState.cleanupVerified,
    cleanedUp: successState.cleanupVerified,
    abortError: null,
    removeError: null,
    cleanupError: null,
    creationRequested: successState.creationRequested,
    creationConfirmed: successState.creationConfirmed,
    writableOpened: successState.writableOpened,
    abortCompleted: successState.abortCompleted,
    removalConfirmed: successState.removalConfirmed,
    targetName,
    outputName: targetName,
    nameSource: "browser-managed",
    bytesWritten: result.bytesWritten,
    outputSha256: result.outputSha256,
    downgradedFromStreaming: false,
    streamingDisabledReason: STREAMING_DISABLED_REASON,
  };
}
