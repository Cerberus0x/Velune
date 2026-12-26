import { TOOL_ID, TOOL_VERSION, FORMAT_COMPAT, normalizeLang, t } from "./i18n.js";
import {
  extractErrorCode,
  formatBytesWithExact,
  formatCleanupErrorSummary,
  formatEffectiveSaveMode,
  formatEngineStatus,
  formatErrorCodeMessage,
  formatMaskName,
  formatProgressPhase,
  formatSaveMode,
  isAbortLikeError,
} from "./formatters.js";
import { canStartSave, createInitialState, getEffectiveSave, getTargetOutputName } from "./state.js";
import { renderAppShell } from "./template.js";
import { ExecutionBridge, getSaveCapabilities } from "./runner.js";

function detectInitialLang() {
  try {
    const params = new URLSearchParams(window.location.search);
    const q = params.get("lang");
    if (q === "en" || q === "en-US") return "en";
    if (q === "zh" || q === "zh-CN") return "zh-CN";
  } catch {
    // ignore on restricted file:// environments
  }
  if (window.location.hash === "#en") return "en";
  return "zh-CN";
}

function getEl(id) {
  return document.getElementById(id);
}

function extractOutcomeFields(obj, fallbackTargetName) {
  const abortError = obj && typeof obj.abortError === "string" && obj.abortError ? obj.abortError : null;
  const removeError = obj && typeof obj.removeError === "string" && obj.removeError ? obj.removeError : null;
  const cleanupError = formatCleanupErrorSummary({
    abortError,
    removeError,
    cleanupError: obj && typeof obj.cleanupError === "string" && obj.cleanupError ? obj.cleanupError : null,
  });
  const hasBoolean = (v) => typeof v === "boolean";
  const creationConfirmed = obj && hasBoolean(obj.creationConfirmed) ? obj.creationConfirmed : null;
  const creationRequested =
    obj && hasBoolean(obj.creationRequested)
      ? obj.creationRequested
      : creationConfirmed === true
        ? true
        : null;
  const writableOpened = obj && hasBoolean(obj.writableOpened) ? obj.writableOpened : null;
  // Rule 2: A writable stream that was not confirmed opened can never be reported as aborted.
  const rawAbortCompleted = obj && hasBoolean(obj.abortCompleted) ? obj.abortCompleted : null;
  const abortCompleted = writableOpened === true ? rawAbortCompleted : false;
  const removalConfirmed = obj && hasBoolean(obj.removalConfirmed) ? obj.removalConfirmed : null;

  let targetState = obj && typeof obj.targetState === "string" ? obj.targetState : null;
  let cleanupVerified = obj && hasBoolean(obj.cleanupVerified) ? obj.cleanupVerified : null;

  // Rule 1: Creation requested but unconfirmed always maps to possible_leftover / cleanupVerified=false.
  if (creationRequested === true && creationConfirmed !== true) {
    targetState = "possible_leftover";
    cleanupVerified = false;
  }

  // Defense-in-depth: never claim created_and_removed unless creation, stream, and removal are explicitly confirmed.
  if (targetState === "created_and_removed") {
    const streamClean = writableOpened !== true || abortCompleted === true;
    const removalOk = removalConfirmed === true;
    if (
      creationConfirmed !== true ||
      !streamClean ||
      !removalOk ||
      abortError !== null ||
      removeError !== null ||
      cleanupVerified !== true
    ) {
      targetState = "possible_leftover";
      cleanupVerified = false;
    }
  }

  const targetName =
    obj && typeof obj.targetName === "string" && obj.targetName.length > 0
      ? obj.targetName
      : fallbackTargetName;
  return {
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
    targetName,
  };
}

function isPossibleLeftoverOutcome(info) {
  if (!info) return true;
  if (info.creationRequested === true && info.creationConfirmed !== true) return true;
  if (info.targetState === "possible_leftover") return true;
  if (info.cleanupVerified === false) return true;
  if (info.writableOpened === true && info.abortCompleted !== true) return true;
  if (info.abortError || info.removeError) return true;
  return false;
}

function mountApp() {
  const root = getEl("app-root") || document.body;
  const initialLang = detectInitialLang();
  const capabilities = getSaveCapabilities();
  const state = createInitialState(capabilities, initialLang);
  let activeAbortController = null;
  let activeSaveOpSeq = 0;
  let sourceOpSeq = 0;
  let pickLaunchSeq = 0;
  let copyTimer = null;
  const pendingCompatInputs = [];

  const workerSource =
    typeof window !== "undefined" && typeof window.__APATE_WORKER_SOURCE__ === "string"
      ? window.__APATE_WORKER_SOURCE__
      : null;

  const bridge = new ExecutionBridge(workerSource, (engine) => {
    state.engine = engine;
    renderCapabilities();
  });

  if (!root.querySelector("#apate-app")) {
    root.innerHTML = renderAppShell(state.lang);
  }

  const els = {
    langToggle: getEl("lang-toggle"),
    dropzone: getEl("dropzone"),
    pickPrimaryBtn: getEl("pick-primary-btn"),
    pickFallbackBtn: getEl("pick-fallback-btn"),
    fileInput: getEl("file-input"),
    fileInputHost: getEl("file-input-host"),
    pickerCapabilityNote: getEl("picker-capability-note"),
    capSaveMode: getEl("cap-save-mode"),
    capEngineMode: getEl("cap-engine-mode"),
    capSourceGuard: getEl("cap-source-guard"),

    inspectingPanel: getEl("inspecting-panel"),
    inspectPanel: getEl("inspect-panel"),
    confidenceBox: getEl("confidence-box"),
    confidenceHead: getEl("confidence-head"),
    confidenceBody: getEl("confidence-body"),
    structureAckWrap: getEl("structure-ack-wrap"),
    structureAckCheckbox: getEl("structure-ack-checkbox"),
    metaFilename: getEl("meta-filename"),
    metaOriginalSize: getEl("meta-original-size"),
    metaOutputSize: getEl("meta-output-size"),
    metaMaskLength: getEl("meta-mask-length"),
    metaMaskName: getEl("meta-mask-name"),
    metaSavedHead: getEl("meta-saved-head"),
    metaTailStart: getEl("meta-tail-start"),
    metaSuggestedName: getEl("meta-suggested-name"),
    outputNameInput: getEl("output-name-input"),
    metaSaveMode: getEl("meta-save-mode"),
    blobLimitWarning: getEl("blob-limit-warning"),
    blobLimitWarningBody: getEl("blob-limit-warning-body"),
    saveBtn: getEl("save-btn"),
    saveActionHint: getEl("save-action-hint"),
    saveManualGuardHint: getEl("save-manual-guard-hint"),
    inspectChooseAnotherBtn: getEl("inspect-choose-another-btn"),

    savingPanel: getEl("saving-panel"),
    progressTrack: getEl("progress-track"),
    progressBar: getEl("progress-bar"),
    progressPhase: getEl("progress-phase"),
    progressBytes: getEl("progress-bytes"),
    cancelBtn: getEl("cancel-btn"),

    cancelledPanel: getEl("cancelled-panel"),
    cancelledBody: getEl("cancelled-body"),
    cancelledCleanupWarning: getEl("cancelled-cleanup-warning"),
    cancelledCleanupWarningTitle: getEl("cancelled-cleanup-warning-title"),
    cancelledCleanupWarningBody: getEl("cancelled-cleanup-warning-body"),
    cancelledRetryBtn: getEl("cancelled-retry-btn"),
    cancelledChooseBtn: getEl("cancelled-choose-btn"),

    successPanel: getEl("success-panel"),
    successTitle: getEl("success-title"),
    successSubtitle: getEl("success-subtitle"),
    successDirectoryRow: getEl("success-directory-row"),
    successDirectoryName: getEl("success-directory-name"),
    successOutputName: getEl("success-output-name"),
    successOutputBytes: getEl("success-output-bytes"),
    successSaveMode: getEl("success-save-mode"),
    successShaValue: getEl("success-sha-value"),
    successShaCaveat: getEl("success-sha-caveat"),
    copyShaBtn: getEl("copy-sha-btn"),
    successPickNextBtn: getEl("success-pick-next-btn"),
    successReinspectBtn: getEl("success-reinspect-btn"),

    errorPanel: getEl("error-panel"),
    errorTitle: getEl("error-title"),
    errorBody: getEl("error-body"),
    errorFileNote: getEl("error-file-note"),
    errorCleanupWarning: getEl("error-cleanup-warning"),
    errorCleanupWarningTitle: getEl("error-cleanup-warning-title"),
    errorCleanupWarningBody: getEl("error-cleanup-warning-body"),
    errorCleanupNote: getEl("error-cleanup-note"),
    errorRetryBtn: getEl("error-retry-btn"),
    errorChooseBtn: getEl("error-choose-btn"),
  };

  const supportsOpenPicker = typeof window.showOpenFilePicker === "function";

  function applyStaticLanguage() {
    document.documentElement.lang = state.lang;
    document.title = t(state.lang, "docTitle");
    for (const node of document.querySelectorAll("[data-i18n]")) {
      node.textContent = t(state.lang, node.getAttribute("data-i18n"));
    }
    for (const node of document.querySelectorAll("[data-i18n-version]")) {
      node.textContent = t(state.lang, "versionLabel", { version: TOOL_VERSION });
    }
    for (const node of document.querySelectorAll("[data-i18n-footer]")) {
      node.textContent = t(state.lang, "footerNote", {
        toolId: TOOL_ID,
        version: TOOL_VERSION,
        format: FORMAT_COMPAT,
      });
    }
    els.langToggle.textContent = t(state.lang, "langToggleLabel");
    els.langToggle.setAttribute("aria-label", t(state.lang, "langToggleAria"));
    els.pickFallbackBtn.hidden = !supportsOpenPicker;
  }

  function renderCapabilities() {
    const eff = getEffectiveSave(state);
    const limitMiB = Math.round(eff.maxBlobFallbackBytes / (1024 * 1024));
    els.capSaveMode.textContent = state.file
      ? formatEffectiveSaveMode(state.lang, eff)
      : formatSaveMode(state.lang, state.capabilities);
    els.capEngineMode.textContent = formatEngineStatus(state.lang, state.engine);

    els.capSourceGuard.textContent = t(state.lang, "envSourceGuardManual");
    els.pickerCapabilityNote.textContent = t(state.lang, "pickNoHandleNote", { limit: limitMiB });
  }

  function renderInspection() {
    const ins = state.inspection;
    if (!ins || !ins.ok || !state.file) return;

    const isKnown = ins.confidence === "KNOWN_MASK";
    els.confidenceBox.className = isKnown
      ? "confidence-box confidence-known"
      : "confidence-box confidence-structure";

    if (isKnown) {
      const maskLabel = formatMaskName(state.lang, ins.recognizedMask);
      els.confidenceHead.textContent = t(state.lang, "confidenceKnownTitle");
      els.confidenceBody.textContent = t(state.lang, "confidenceKnownBody", {
        mask: maskLabel,
        maskLen: formatBytesWithExact(state.lang, ins.maskLength),
      });
      els.structureAckWrap.hidden = true;
    } else {
      els.confidenceHead.textContent = t(state.lang, "confidenceStructureTitle");
      els.confidenceBody.textContent = t(state.lang, "confidenceStructureBody");
      els.structureAckWrap.hidden = false;
      els.structureAckCheckbox.checked = state.structureAcknowledged;
    }

    const suggested = ins.suggestedOutputName || `${state.file.name}.restored`;
    els.metaFilename.textContent = state.file.name || "(unnamed)";
    els.metaOriginalSize.textContent = formatBytesWithExact(state.lang, ins.fileSize);
    els.metaOutputSize.textContent = formatBytesWithExact(state.lang, ins.originalLength);
    els.metaMaskLength.textContent = formatBytesWithExact(state.lang, ins.maskLength);
    els.metaMaskName.textContent = formatMaskName(state.lang, ins.recognizedMask);
    els.metaSavedHead.textContent = formatBytesWithExact(state.lang, ins.savedHeadLength);
    els.metaTailStart.textContent = formatBytesWithExact(state.lang, ins.tailStart);
    els.metaSuggestedName.textContent = suggested;
    if (els.outputNameInput.value !== state.customOutputName) {
      els.outputNameInput.value = state.customOutputName;
    }

    const eff = getEffectiveSave(state);
    const limitMiB = Math.round(eff.maxBlobFallbackBytes / (1024 * 1024));
    els.metaSaveMode.textContent = formatEffectiveSaveMode(state.lang, eff);

    const exceedsLimit = eff.exceedsBlobFallbackLimit;
    els.blobLimitWarning.hidden = !exceedsLimit;
    if (exceedsLimit) {
      els.blobLimitWarningBody.textContent = t(state.lang, "blobLimitWarningBody", {
        limit: limitMiB,
        size: formatBytesWithExact(state.lang, ins.originalLength),
      });
    }

    const saveAllowed = canStartSave(state);
    els.saveBtn.disabled = !saveAllowed;
    if (exceedsLimit) {
      els.saveBtn.textContent = t(state.lang, "saveActionExceedsLimit", { limit: limitMiB });
    } else if (ins.confidence === "STRUCTURE_ONLY" && !state.structureAcknowledged) {
      els.saveBtn.textContent = t(state.lang, "saveActionNeedConfirm");
    } else {
      els.saveBtn.textContent = t(state.lang, "saveActionDownloadLabel");
    }

    els.saveActionHint.textContent = t(state.lang, "saveActionDownloadHint");
    els.saveManualGuardHint.hidden = true;
  }

  function renderProgress() {
    const total = Number(state.progress.totalBytes || (state.inspection ? state.inspection.originalLength : 0));
    const written = Number(state.progress.bytesWritten || 0);
    const pct = total > 0 ? Math.min(100, Math.round((written / total) * 100)) : 100;
    els.progressBar.style.width = `${pct}%`;
    els.progressTrack.setAttribute("aria-valuenow", String(pct));
    els.progressPhase.textContent = formatProgressPhase(state.lang, state.progress.phase);
    els.progressBytes.textContent = t(state.lang, "savingBytes", {
      written: formatBytesWithExact(state.lang, written),
      total: formatBytesWithExact(state.lang, total),
    });
    els.cancelBtn.disabled = state.cancelRequested;
    els.cancelBtn.textContent = state.cancelRequested
      ? t(state.lang, "cancellingBtn")
      : t(state.lang, "cancelBtn");
  }

  function renderCancelled() {
    const info = state.cancelInfo || {};
    const leftover = isPossibleLeftoverOutcome(info);

    if (leftover) {
      els.cancelledBody.textContent = t(state.lang, "cancelledBodyPossibleLeftover");
      els.cancelledCleanupWarning.hidden = false;
      els.cancelledCleanupWarningTitle.textContent = t(state.lang, "errorStatePossibleLeftoverTitle");
      const details = formatCleanupErrorSummary(info);
      const baseText = t(state.lang, "errorStatePossibleLeftoverBody");
      els.cancelledCleanupWarningBody.textContent = details
        ? `${baseText} ${t(state.lang, "cleanupErrorDetailLine", { detail: details })}`
        : baseText;
    } else if (info.targetState === "created_and_removed" && info.cleanupVerified === true) {
      if (info.writableOpened === true && info.abortCompleted === true) {
        els.cancelledBody.textContent = t(state.lang, "cancelledBodyCreatedAndRemoved");
      } else if (info.writableOpened === false) {
        els.cancelledBody.textContent = t(state.lang, "cancelledBodyCreatedAndRemovedNoStream");
      } else {
        els.cancelledBody.textContent = t(state.lang, "cancelledBodyCreatedAndRemovedUnknownStream");
      }
      els.cancelledCleanupWarning.hidden = true;
    } else if (info.kind === "picker" && info.creationRequested !== true && info.writableOpened !== true) {
      els.cancelledBody.textContent = t(state.lang, "cancelledBodyPicker");
      els.cancelledCleanupWarning.hidden = true;
    } else {
      els.cancelledBody.textContent = t(state.lang, "cancelledBodyBlob");
      els.cancelledCleanupWarning.hidden = true;
    }
    els.cancelledRetryBtn.hidden = !(state.file && state.inspection && state.inspection.ok);
  }

  function renderSuccess() {
    const res = state.result;
    if (!res) return;
    const limitMiB = Math.round(state.capabilities.maxBlobFallbackBytes / (1024 * 1024));

    els.successTitle.textContent = t(state.lang, "successDownloadTitle");
    els.successSubtitle.textContent = t(state.lang, "successDownloadSubtitle");
    els.successShaCaveat.textContent = t(state.lang, "successDownloadShaCaveat");
    els.successDirectoryRow.hidden = true;
    els.successOutputName.textContent = t(state.lang, "successOutputNameBrowserManaged", {
      name: res.outputName,
    });
    els.successSaveMode.textContent = t(state.lang, "envSaveModeBlob", { limit: limitMiB });

    els.successOutputBytes.textContent = formatBytesWithExact(state.lang, res.bytesWritten);
    els.successShaValue.textContent = res.outputSha256 || "";

    if (state.copyStatus === "copied") {
      els.copyShaBtn.textContent = t(state.lang, "successCopiedSha");
    } else if (state.copyStatus === "failed") {
      els.copyShaBtn.textContent = t(state.lang, "successCopyFail");
    } else {
      els.copyShaBtn.textContent = t(state.lang, "successCopySha");
    }
  }

  function renderError() {
    const err = state.error || {};
    const code = err.code || "READ_ERROR";
    const targetName = err.targetName || getTargetOutputName(state);
    const limitMiB = Math.round(state.capabilities.maxBlobFallbackBytes / (1024 * 1024));

    if (code === "TARGET_ALREADY_EXISTS") {
      els.errorTitle.textContent = t(state.lang, "errorTargetAlreadyExistsTitle");
      els.errorBody.textContent = t(state.lang, "errorTargetAlreadyExistsBody", { name: targetName });
      els.errorRetryBtn.hidden = !(state.file && state.inspection && state.inspection.ok);
    } else if (code === "TARGET_CHECK_FAILED") {
      els.errorTitle.textContent = t(state.lang, "errorTargetCheckFailedTitle");
      els.errorBody.textContent = t(state.lang, "errorTargetCheckFailedBody", {
        name: targetName,
        detail: err.detail || code,
      });
      els.errorRetryBtn.hidden = !(state.file && state.inspection && state.inspection.ok);
    } else if (code === "INVALID_TARGET_NAME") {
      els.errorTitle.textContent = t(state.lang, "errorInvalidTargetNameTitle");
      els.errorBody.textContent = t(state.lang, "errorInvalidTargetNameBody", { name: targetName });
      els.errorRetryBtn.hidden = !(state.file && state.inspection && state.inspection.ok);
    } else if (code === "SAME_SOURCE_TARGET") {
      els.errorTitle.textContent = t(state.lang, "errorSameSourceTitle");
      els.errorBody.textContent = t(state.lang, "errorSameSourceBody");
      els.errorRetryBtn.hidden = !(state.file && state.inspection && state.inspection.ok);
    } else if (code === "SAME_SOURCE_UNVERIFIABLE") {
      els.errorTitle.textContent = t(state.lang, "errorSameSourceUnverifiableTitle");
      els.errorBody.textContent = t(state.lang, "errorSameSourceUnverifiableBody");
      els.errorRetryBtn.hidden = !(state.file && state.inspection && state.inspection.ok);
    } else if (code === "DOWNLOAD_BLOCKED") {
      els.errorTitle.textContent = t(state.lang, "errorDownloadBlockedTitle");
      els.errorBody.textContent = t(state.lang, "errorDownloadBlockedBody");
      els.errorRetryBtn.hidden = !(state.file && state.inspection && state.inspection.ok);
    } else if (code === "EXCEEDS_BLOB_FALLBACK_LIMIT") {
      els.errorTitle.textContent = t(state.lang, "errorLimitTitle");
      els.errorBody.textContent = t(state.lang, "errorLimitBody", {
        limit: limitMiB,
        size: state.inspection
          ? formatBytesWithExact(state.lang, state.inspection.originalLength)
          : "-",
      });
      els.errorRetryBtn.hidden = true;
    } else if (code === "READ_ERROR" && err.errorOrigin === "get-file") {
      els.errorTitle.textContent = t(state.lang, "errorGetFileTitle");
      els.errorBody.textContent = t(state.lang, "errorGetFileBody");
      els.errorRetryBtn.hidden = true;
    } else if (state.phase === "invalid") {
      els.errorTitle.textContent =
        code === "READ_ERROR" ? t(state.lang, "errorReadTitle") : t(state.lang, "errorTitle");
      els.errorBody.textContent = formatErrorCodeMessage(state.lang, code, err.detail);
      els.errorRetryBtn.hidden = true;
    } else {
      const rawDetail = formatErrorCodeMessage(state.lang, code, err.detail);
      const endPunct = state.lang === "zh-CN" ? "。" : ".";
      const detail = /[。.!?]$/.test(rawDetail) ? rawDetail : `${rawDetail}${endPunct}`;
      els.errorTitle.textContent = t(state.lang, "errorGenericTitle");
      els.errorBody.textContent = t(state.lang, "errorGenericBody", { detail });
      els.errorRetryBtn.hidden = !(state.file && state.inspection && state.inspection.ok);
    }

    // P1-02-SAVE-02: Strictly render targetState and cleanupVerified without false assurances.
    if (state.phase === "invalid") {
      els.errorCleanupWarning.hidden = true;
      els.errorCleanupNote.textContent = t(state.lang, "errorStateNotCreatedNote");
    } else if (isPossibleLeftoverOutcome(err)) {
      els.errorCleanupWarning.hidden = false;
      els.errorCleanupWarningTitle.textContent = t(state.lang, "errorStatePossibleLeftoverTitle");
      const details = formatCleanupErrorSummary(err);
      const baseText = t(state.lang, "errorStatePossibleLeftoverBody");
      els.errorCleanupWarningBody.textContent = details
        ? `${baseText} ${t(state.lang, "cleanupErrorDetailLine", { detail: details })}`
        : baseText;
      els.errorCleanupNote.textContent = t(state.lang, "errorStatePossibleLeftoverNote", {
        name: targetName,
      });
    } else if (err.targetState === "created_and_removed" && err.cleanupVerified === true) {
      els.errorCleanupWarning.hidden = true;
      if (err.writableOpened === true && err.abortCompleted === true) {
        els.errorCleanupNote.textContent = t(state.lang, "errorStateCreatedAndRemovedNote");
      } else if (err.writableOpened === false) {
        els.errorCleanupNote.textContent = t(state.lang, "errorStateCreatedAndRemovedNoStreamNote");
      } else {
        els.errorCleanupNote.textContent = t(state.lang, "errorStateCreatedAndRemovedUnknownStreamNote");
      }
    } else {
      els.errorCleanupWarning.hidden = true;
      els.errorCleanupNote.textContent = t(state.lang, "errorStateNotCreatedNote");
    }

    if (state.file) {
      els.errorFileNote.hidden = false;
      els.errorFileNote.textContent = `${t(state.lang, "selectedFileLabel")}: ${state.file.name} · ${formatBytesWithExact(state.lang, state.file.size)}`;
    } else {
      els.errorFileNote.hidden = true;
    }
  }

  function render() {
    applyStaticLanguage();
    renderCapabilities();

    const busy = state.phase === "saving";
    els.dropzone.classList.toggle("is-disabled", busy);
    els.pickPrimaryBtn.disabled = busy;
    els.pickFallbackBtn.disabled = busy;

    els.inspectingPanel.hidden = state.phase !== "inspecting";
    els.inspectPanel.hidden = state.phase !== "ready";
    els.savingPanel.hidden = state.phase !== "saving";
    els.cancelledPanel.hidden = state.phase !== "cancelled";
    els.successPanel.hidden = state.phase !== "success";
    els.errorPanel.hidden = state.phase !== "invalid" && state.phase !== "error";

    if (state.phase === "ready") renderInspection();
    else if (state.phase === "saving") renderProgress();
    else if (state.phase === "cancelled") renderCancelled();
    else if (state.phase === "success") renderSuccess();
    else if (state.phase === "invalid" || state.phase === "error") renderError();
  }

  function clearLoadedFileState({ preserveOpSeq = false } = {}) {
    if (!preserveOpSeq) {
      sourceOpSeq += 1;
      pickLaunchSeq += 1;
    }
    if (activeAbortController) {
      const ctrl = activeAbortController;
      activeAbortController = null;
      activeSaveOpSeq = 0;
      try {
        ctrl.abort();
      } catch {
        // ignore abort errors during source switch/reset
      }
    } else {
      activeSaveOpSeq = 0;
    }
    state.file = null;
    state.sourceHandle = null;
    state.sourceOrigin = null;
    state.inspection = null;
    state.customOutputName = "";
    state.structureAcknowledged = false;
    state.cancelRequested = false;
    state.cancelInfo = null;
    state.result = null;
    state.error = null;
    state.copyStatus = "idle";
    els.structureAckCheckbox.checked = false;
    els.outputNameInput.value = "";
    els.fileInput.value = "";
    els.saveBtn.disabled = true;
  }

  function enterGetFileErrorState(err, targetName = "") {
    clearLoadedFileState({ preserveOpSeq: true });
    state.error = {
      code: "READ_ERROR",
      errorOrigin: "get-file",
      detail: err && err.message ? err.message : null,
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
      targetName,
    };
    state.phase = "error";
    render();
  }

  function resetToPicker(openInput = false) {
    if (state.phase === "saving") return;
    clearLoadedFileState();
    state.phase = "idle";
    render();
    if (openInput) {
      triggerPrimaryFilePick();
    }
  }

  async function selectFile(file, sourceHandle, sourceOrigin, existingOpSeq = null) {
    if (!file || state.phase === "saving") return;
    if (existingOpSeq !== null && existingOpSeq !== sourceOpSeq) return;
    const opSeq = existingOpSeq === null ? ++sourceOpSeq : existingOpSeq;
    if (existingOpSeq === null) {
      pickLaunchSeq += 1;
    }
    state.phase = "inspecting";
    state.file = file;
    state.sourceHandle = sourceHandle || null;
    state.sourceOrigin = sourceOrigin || null;
    state.inspection = null;
    state.customOutputName = "";
    state.structureAcknowledged = false;
    state.cancelRequested = false;
    state.cancelInfo = null;
    state.result = null;
    state.error = null;
    state.copyStatus = "idle";
    els.structureAckCheckbox.checked = false;
    els.outputNameInput.value = "";
    els.saveBtn.disabled = true;
    render();

    try {
      const inspection = await bridge.inspect(file);
      if (opSeq !== sourceOpSeq) return;
      if (inspection && inspection.ok) {
        state.inspection = inspection;
        state.customOutputName = inspection.suggestedOutputName || `${file.name}.restored`;
        state.phase = "ready";
      } else {
        state.inspection = inspection || null;
        const rawCode = inspection && inspection.code ? inspection.code : "INVALID_LAYOUT";
        const code = rawCode === "ABORTED" || rawCode === "ABORT_ERR" ? "READ_ERROR" : rawCode;
        state.error = {
          code,
          messageKey:
            code === "READ_ERROR"
              ? "errorCodes.READ_ERROR"
              : inspection && inspection.messageKey
                ? inspection.messageKey
                : null,
          detail: inspection && inspection.message ? inspection.message : null,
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
          targetName: file.name,
        };
        state.phase = "invalid";
      }
    } catch (err) {
      if (opSeq !== sourceOpSeq) return;
      // P1-02-SAVE-02-R6-01: Inspection never exposes a user-cancel action; any unexpected
      // AbortError during trailer/mask reads must be classified as READ_ERROR, never ABORTED.
      const rawCode = extractErrorCode(err);
      const code = rawCode === "ABORTED" || rawCode === "ABORT_ERR" ? "READ_ERROR" : rawCode;
      state.error = {
        code,
        detail: err && err.message ? err.message : null,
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
        targetName: file.name,
      };
      state.phase = "invalid";
    }
    render();
  }

  async function triggerPrimaryFilePick() {
    if (state.phase === "saving") return;
    if (supportsOpenPicker) {
      // P1-02-SAVE-02-R8-02: Bind picker launch generation and pre-launch sourceOpSeq
      // WITHOUT clearing currently loaded file A. If a newer launch or source change happens
      // while the picker is open, the stale result/error/fallback is silently discarded.
      const launchSeq = ++pickLaunchSeq;
      const beforeSourceSeq = sourceOpSeq;
      let handles;
      try {
        handles = await window.showOpenFilePicker({ multiple: false });
      } catch (err) {
        if (launchSeq !== pickLaunchSeq || sourceOpSeq !== beforeSourceSeq || state.phase === "saving") {
          return;
        }
        if (err && err.name === "AbortError") {
          return;
        }
        // Gracefully fall back to an isolated compat <input type="file"> on file:// SecurityError or unsupported errors
        openCompatFileInput();
        return;
      }
      if (launchSeq !== pickLaunchSeq || sourceOpSeq !== beforeSourceSeq || state.phase === "saving") {
        return;
      }
      if (!handles || !handles[0]) return;
      const handle = handles[0];
      // P1-02-SAVE-02-R7-01: As soon as a valid new handle is selected, advance the unified
      // sourceOpSeq and immediately invalidate prior file A BEFORE awaiting handle.getFile().
      const opSeq = ++sourceOpSeq;
      clearLoadedFileState({ preserveOpSeq: true });
      state.phase = "inspecting";
      render();
      let file;
      try {
        file = await handle.getFile();
      } catch (err) {
        if (opSeq !== sourceOpSeq) return;
        // P1-02-SAVE-02-R6-01: Once the picker returned a handle, getFile() failures
        // (including AbortError) are NOT picker cancellations. Surface explicit READ_ERROR.
        enterGetFileErrorState(err, handle && typeof handle.name === "string" ? handle.name : "");
        return;
      }
      if (opSeq !== sourceOpSeq) return;
      if (!file) {
        enterGetFileErrorState(null, handle && typeof handle.name === "string" ? handle.name : "");
        return;
      }
      await selectFile(file, handle, "fsa", opSeq);
      return;
    }
    openCompatFileInput();
  }

  function removeCompatInputNode(input) {
    if (input && input.parentNode && typeof input.parentNode.removeChild === "function") {
      input.parentNode.removeChild(input);
    } else if (input && typeof input.remove === "function") {
      input.remove();
    }
  }

  function detachCompatInput(input) {
    const idx = pendingCompatInputs.indexOf(input);
    if (idx >= 0) {
      pendingCompatInputs.splice(idx, 1);
    }
    removeCompatInputNode(input);
  }

  // P1-02-SAVE-02-R9-01 / R9-02: Create an isolated <input type="file"> outside #dropzone
  // per compat launch so its change event is permanently bound to (launchSeq, beforeSourceSeq)
  // and cannot bubble into #dropzone or overwrite newer sources / failed drops.
  function openCompatFileInput() {
    if (state.phase === "saving") return;
    const launchSeq = ++pickLaunchSeq;
    const beforeSourceSeq = sourceOpSeq;
    const input = document.createElement("input");
    input.type = "file";
    input.className = "sr-only";
    input.tabIndex = -1;
    if (typeof input.setAttribute === "function") {
      input.setAttribute("type", "file");
      input.setAttribute("tabindex", "-1");
      input.setAttribute("aria-hidden", "true");
      input.setAttribute("data-apate-compat-launch", String(launchSeq));
    }

    const host =
      els.fileInputHost ||
      (els.fileInput && els.fileInput.parentNode && els.fileInput.parentNode !== els.dropzone
        ? els.fileInput.parentNode
        : document.body);
    if (host && typeof host.appendChild === "function") {
      host.appendChild(input);
    }

    let settled = false;
    const cleanup = () => {
      if (settled) return;
      settled = true;
      detachCompatInput(input);
    };

    input.addEventListener("click", (ev) => {
      if (ev && typeof ev.stopPropagation === "function") {
        ev.stopPropagation();
      }
    });

    input.addEventListener("cancel", () => {
      cleanup();
    });

    input.addEventListener("change", () => {
      if (settled) return;
      if (launchSeq !== pickLaunchSeq || sourceOpSeq !== beforeSourceSeq || state.phase === "saving") {
        cleanup();
        return;
      }
      const file = input.files && input.files[0];
      if (!file) {
        cleanup();
        return;
      }
      const opSeq = ++sourceOpSeq;
      pickLaunchSeq += 1;
      cleanup();
      selectFile(file, null, "input", opSeq);
    });

    pendingCompatInputs.push(input);
    while (pendingCompatInputs.length > 32) {
      removeCompatInputNode(pendingCompatInputs.shift());
    }

    input.click();
  }

  function triggerFallbackFilePick() {
    openCompatFileInput();
  }

  async function startSave() {
    if (!canStartSave(state)) return;
    pickLaunchSeq += 1;
    const file = state.file;
    const inspection = state.inspection;
    const targetName = els.outputNameInput.value;
    state.customOutputName = targetName;
    const effectiveSave = getEffectiveSave(state);

    const saveOpSeq = sourceOpSeq;
    const controller = new AbortController();
    activeAbortController = controller;
    activeSaveOpSeq = saveOpSeq;
    state.cancelRequested = false;
    state.cancelInfo = null;
    state.result = null;
    state.error = null;
    state.copyStatus = "idle";
    state.progress = {
      bytesWritten: 0,
      totalBytes: inspection.originalLength,
      phase: "prepare",
    };
    state.phase = "saving";
    render();

    try {
      const outcome = await bridge.saveReveal({
        file,
        sourceHandle: state.sourceHandle,
        inspection,
        suggestedName: targetName,
        signal: controller.signal,
        onProgress: (info) => {
          if (saveOpSeq !== sourceOpSeq || state.phase !== "saving") return;
          state.progress = {
            bytesWritten: info && typeof info.bytesWritten === "number" ? info.bytesWritten : state.progress.bytesWritten,
            totalBytes: info && typeof info.totalBytes === "number" ? info.totalBytes : inspection.originalLength,
            phase: info && info.phase ? info.phase : state.progress.phase,
          };
          renderProgress();
        },
      });

      if (saveOpSeq !== sourceOpSeq || activeSaveOpSeq !== saveOpSeq) return;

      const userCancelRequested =
        controller.signal.aborted === true || state.cancelRequested === true;

      if (outcome && (outcome.outcome === "cancelled" || (outcome.cancelled === true && outcome.outcome !== "error"))) {
        const fields = extractOutcomeFields(outcome, targetName);
        const rawKind = typeof outcome.cancelKind === "string"
          ? outcome.cancelKind
          : outcome.reason === "picker-cancelled"
            ? "picker"
            : fields.writableOpened === true
              ? "aborted"
              : "user-cancel";
        const cancelKind =
          rawKind === "picker" && (fields.creationRequested === true || fields.writableOpened === true)
            ? "aborted"
            : rawKind;
        state.cancelInfo = { kind: cancelKind, ...fields };
        state.phase = "cancelled";
        render();
        return;
      }

      if (outcome && outcome.ok === false) {
        const rawCode = outcome.code || outcome.errorCode || "WRITE_ERROR";
        const fields = extractOutcomeFields(outcome, targetName);
        const isCancelledOutcome =
          outcome.outcome === "cancelled" ||
          (outcome.outcome !== "error" && userCancelRequested && (rawCode === "ABORTED" || rawCode === "ABORT_ERR"));
        if (isCancelledOutcome) {
          const rawKind = typeof outcome.cancelKind === "string"
            ? outcome.cancelKind
            : fields.writableOpened === true
              ? "aborted"
              : "user-cancel";
          const cancelKind =
            rawKind === "picker" && (fields.creationRequested === true || fields.writableOpened === true)
              ? "aborted"
              : rawKind;
          state.cancelInfo = { kind: cancelKind, ...fields };
          state.phase = "cancelled";
        } else {
          const errCode = rawCode === "ABORTED" || rawCode === "ABORT_ERR" ? "WRITE_ERROR" : rawCode;
          state.error = { code: errCode, detail: outcome.message || null, ...fields };
          state.phase = "error";
        }
        render();
        return;
      }

      const saveMode = outcome.mode || effectiveSave.mode;
      const targetState =
        outcome && typeof outcome.targetState === "string"
          ? outcome.targetState
          : "download_initiated";
      const deliveryStatus =
        outcome && typeof outcome.deliveryStatus === "string"
          ? outcome.deliveryStatus
          : "download-initiated";
      const outputName =
        (outcome && (outcome.outputName || outcome.targetName)) || targetName;

      state.result = {
        bytesWritten: outcome.bytesWritten,
        outputSha256: outcome.outputSha256,
        outputName,
        targetName: outcome.targetName || outputName,
        directoryName: "",
        nameSource: outcome.nameSource || "browser-managed",
        saveMode,
        deliveryStatus,
        targetState,
      };
      state.phase = "success";
      render();
    } catch (err) {
      if (saveOpSeq !== sourceOpSeq || activeSaveOpSeq !== saveOpSeq) return;
      const userCancelRequested =
        controller.signal.aborted === true || state.cancelRequested === true;
      const fields = extractOutcomeFields(err, targetName);
      // Rule 3: Only genuine cancellation (explicit outcome==='cancelled' or userCancelRequested)
      // enters #cancelled-panel. Any unexpected AbortError without user cancel goes to #error-panel.
      const isCancelled =
        err && typeof err === "object" && err.outcome === "cancelled"
          ? true
          : err && typeof err === "object" && err.outcome === "error"
            ? false
            : userCancelRequested && isAbortLikeError(err);

      if (isCancelled) {
        const rawKind =
          err && typeof err.cancelKind === "string"
            ? err.cancelKind
            : fields.writableOpened === true
              ? "aborted"
              : "user-cancel";
        const cancelKind =
          rawKind === "picker" && (fields.creationRequested === true || fields.writableOpened === true)
            ? "aborted"
            : rawKind;
        state.cancelInfo = { kind: cancelKind, ...fields };
        state.phase = "cancelled";
      } else {
        const rawCode = extractErrorCode(err);
        const code = rawCode === "ABORTED" || rawCode === "ABORT_ERR" ? "WRITE_ERROR" : rawCode;
        state.error = {
          code,
          detail: err && err.message ? err.message : null,
          reason: (err && (err.reason || (err.details && err.details.reason))) || null,
          ...fields,
        };
        state.phase = "error";
      }
      render();
    } finally {
      if (activeSaveOpSeq === saveOpSeq) {
        activeAbortController = null;
        activeSaveOpSeq = 0;
        state.cancelRequested = false;
      }
    }
  }

  function handleCancel() {
    if (state.phase !== "saving" || !activeAbortController || state.cancelRequested) return;
    state.cancelRequested = true;
    renderProgress();
    activeAbortController.abort();
  }

  async function copySha256() {
    const sha = state.result && state.result.outputSha256;
    if (!sha) return;
    let ok = false;
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      try {
        await navigator.clipboard.writeText(sha);
        ok = true;
      } catch {
        ok = false;
      }
    }
    if (!ok) {
      try {
        const ta = document.createElement("textarea");
        ta.value = sha;
        ta.setAttribute("readonly", "");
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        ok = document.execCommand("copy");
        document.body.removeChild(ta);
      } catch {
        ok = false;
      }
    }
    state.copyStatus = ok ? "copied" : "failed";
    renderSuccess();
    if (copyTimer) clearTimeout(copyTimer);
    copyTimer = setTimeout(() => {
      state.copyStatus = "idle";
      if (state.phase === "success") renderSuccess();
    }, 2200);
  }

  // Event bindings
  els.langToggle.addEventListener("click", () => {
    state.lang = normalizeLang(state.lang === "zh-CN" ? "en" : "zh-CN");
    render();
  });

  els.pickPrimaryBtn.addEventListener("click", (ev) => {
    ev.stopPropagation();
    triggerPrimaryFilePick();
  });

  els.pickFallbackBtn.addEventListener("click", (ev) => {
    ev.stopPropagation();
    triggerFallbackFilePick();
  });

  els.dropzone.addEventListener("click", (ev) => {
    const target = ev && ev.target;
    if (target) {
      if (target === els.fileInput) return;
      const tag = typeof target.tagName === "string" ? target.tagName.toLowerCase() : "";
      if (tag === "input" || tag === "button") return;
      if (target.type === "file") return;
      if (typeof target.closest === "function" && target.closest("button, input")) return;
    }
    triggerPrimaryFilePick();
  });

  els.dropzone.addEventListener("keydown", (ev) => {
    if (!ev || ev.target !== els.dropzone || (ev.currentTarget && ev.target !== ev.currentTarget)) {
      return;
    }
    if (ev.key === "Enter" || ev.key === " ") {
      ev.preventDefault();
      triggerPrimaryFilePick();
    }
  });

  els.fileInput.addEventListener("click", (ev) => {
    if (ev && typeof ev.stopPropagation === "function") {
      ev.stopPropagation();
    }
  });

  els.fileInput.addEventListener("change", () => {
    if (state.phase === "saving") return;
    const file = els.fileInput.files && els.fileInput.files[0];
    if (file) {
      pickLaunchSeq += 1;
      selectFile(file, null, "input");
    }
  });

  els.dropzone.addEventListener("dragover", (ev) => {
    ev.preventDefault();
    if (state.phase === "saving") return;
    els.dropzone.classList.add("is-dragover");
  });

  els.dropzone.addEventListener("dragleave", (ev) => {
    if (!els.dropzone.contains(ev.relatedTarget)) {
      els.dropzone.classList.remove("is-dragover");
    }
  });

  els.dropzone.addEventListener("drop", async (ev) => {
    ev.preventDefault();
    els.dropzone.classList.remove("is-dragover");
    if (state.phase === "saving") return;

    const dt = ev.dataTransfer;
    if (!dt) return;

    // P1-02-SAVE-02-R7-01 / R8-01: Synchronously detect file drops and snapshot fallback
    // File objects (catching sync getAsFile() exceptions) before any await.
    const fallbackFiles = dt.files ? Array.from(dt.files).filter(Boolean) : [];
    const items = dt.items ? Array.from(dt.items) : [];
    const fileItems = items.filter(
      (it) => it && (it.kind === "file" || (!it.kind && typeof it.getAsFileSystemHandle === "function")),
    );
    const isFileDrop = fallbackFiles.length > 0 || fileItems.length > 0;

    // Ignore plain non-file drops (e.g., text/plain) without clearing loaded file A.
    if (!isFileDrop) {
      return;
    }

    // Invalidate prior file A and any pending picker / handle-fetch operations immediately.
    pickLaunchSeq += 1;
    const opSeq = ++sourceOpSeq;

    let itemFallbackFile = null;
    let getAsFileErr = null;
    for (const item of fileItems) {
      if (typeof item.getAsFile === "function") {
        try {
          const f = item.getAsFile();
          if (f) {
            itemFallbackFile = f;
            break;
          }
        } catch (err) {
          if (!getAsFileErr) getAsFileErr = err;
        }
      }
    }
    const fallbackFile = fallbackFiles[0] || itemFallbackFile || null;
    const handleItem = fileItems.find((it) => typeof it.getAsFileSystemHandle === "function") || null;

    if (handleItem) {
      clearLoadedFileState({ preserveOpSeq: true });
      state.phase = "inspecting";
      render();

      let handle = null;
      let getHandleErr = null;
      try {
        handle = await handleItem.getAsFileSystemHandle();
      } catch (err) {
        getHandleErr = err;
      }
      if (opSeq !== sourceOpSeq) return;

      if (handle && handle.kind === "file") {
        let file;
        try {
          file = await handle.getFile();
        } catch (err) {
          if (opSeq !== sourceOpSeq) return;
          if (fallbackFile) {
            await selectFile(fallbackFile, null, "drop", opSeq);
            return;
          }
          enterGetFileErrorState(err, typeof handle.name === "string" ? handle.name : "");
          return;
        }
        if (opSeq !== sourceOpSeq) return;
        if (!file) {
          if (fallbackFile) {
            await selectFile(fallbackFile, null, "drop", opSeq);
            return;
          }
          enterGetFileErrorState(null, typeof handle.name === "string" ? handle.name : "");
          return;
        }
        await selectFile(file, handle, "drop-handle", opSeq);
        return;
      }

      if (opSeq !== sourceOpSeq) return;
      if (fallbackFile) {
        await selectFile(fallbackFile, null, "drop", opSeq);
        return;
      }
      enterGetFileErrorState(getHandleErr || getAsFileErr, "");
      return;
    }

    if (fallbackFile) {
      await selectFile(fallbackFile, null, "drop", opSeq);
      return;
    }

    // File drop with no getAsFileSystemHandle() and no usable File fallback.
    enterGetFileErrorState(getAsFileErr, "");
  });

  els.outputNameInput.addEventListener("input", () => {
    state.customOutputName = els.outputNameInput.value;
  });

  els.structureAckCheckbox.addEventListener("change", () => {
    state.structureAcknowledged = Boolean(els.structureAckCheckbox.checked);
    renderInspection();
  });

  els.saveBtn.addEventListener("click", startSave);
  els.cancelBtn.addEventListener("click", handleCancel);
  els.copyShaBtn.addEventListener("click", copySha256);

  els.inspectChooseAnotherBtn.addEventListener("click", triggerPrimaryFilePick);
  els.cancelledChooseBtn.addEventListener("click", triggerPrimaryFilePick);
  els.cancelledRetryBtn.addEventListener("click", () => {
    if (state.file && state.inspection && state.inspection.ok) {
      state.structureAcknowledged = false;
      els.structureAckCheckbox.checked = false;
      state.phase = "ready";
      render();
    } else {
      triggerPrimaryFilePick();
    }
  });
  els.successPickNextBtn.addEventListener("click", triggerPrimaryFilePick);
  els.successReinspectBtn.addEventListener("click", () => {
    if (state.file && state.inspection && state.inspection.ok) {
      state.structureAcknowledged = false;
      els.structureAckCheckbox.checked = false;
      state.phase = "ready";
      render();
    }
  });
  els.errorChooseBtn.addEventListener("click", triggerPrimaryFilePick);
  els.errorRetryBtn.addEventListener("click", () => {
    if (state.file && state.inspection && state.inspection.ok) {
      state.structureAcknowledged = false;
      els.structureAckCheckbox.checked = false;
      state.phase = "ready";
      render();
    } else {
      triggerPrimaryFilePick();
    }
  });

  window.addEventListener("beforeunload", () => bridge.dispose());

  render();
  // Probe worker asynchronously on idle so capability readout reflects actual file:// policy.
  setTimeout(() => {
    bridge.ensureEngine().catch(() => {});
  }, 0);
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", mountApp, { once: true });
} else {
  mountApp();
}
