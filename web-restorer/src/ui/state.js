import { resolveEffectiveSaveMode } from "../io/save.js";

export function createInitialState(capabilities, lang = "zh-CN") {
  return {
    lang,
    phase: "idle", // idle | inspecting | ready | invalid | saving | cancelled | success | error
    capabilities,
    engine: {
      mode: "pending", // pending | worker | main
      reason: null, // null | blocked | unavailable | runtime
    },
    file: null,
    sourceHandle: null,
    sourceOrigin: null, // "fsa" | "input" | "drop-handle" | "drop"
    inspection: null,
    customOutputName: "",
    structureAcknowledged: false,
    progress: {
      bytesWritten: 0,
      totalBytes: 0,
      phase: "prepare",
    },
    cancelRequested: false,
    cancelInfo: null, // { kind, targetState, cleanupVerified, creationRequested, creationConfirmed, writableOpened, abortCompleted, removalConfirmed, abortError, removeError, cleanupError, targetName }
    result: null, // { bytesWritten, outputSha256, outputName, targetName, directoryName, nameSource, saveMode, deliveryStatus, targetState }
    error: null, // { code, messageKey, detail, targetState, cleanupVerified, creationRequested, creationConfirmed, writableOpened, abortCompleted, removalConfirmed, abortError, removeError, cleanupError, targetName, reason }
    copyStatus: "idle", // idle | copied | failed
  };
}

export function getEffectiveSave(state) {
  const hasInspection = Boolean(state.inspection && state.inspection.ok);
  return resolveEffectiveSaveMode({
    capabilities: state.capabilities,
    sourceHandle: state.sourceHandle,
    originalLength: hasInspection ? state.inspection.originalLength : 0,
    maxBlobFallbackBytes: state.capabilities?.maxBlobFallbackBytes,
  });
}

export function getTargetOutputName(state) {
  if (typeof state.customOutputName === "string" && state.customOutputName.length > 0) {
    return state.customOutputName;
  }
  if (state.inspection && state.inspection.suggestedOutputName) {
    return state.inspection.suggestedOutputName;
  }
  if (state.file && state.file.name) {
    return `${state.file.name}.restored`;
  }
  return "output.restored";
}

export function canStartSave(state) {
  if (state.phase !== "ready" || !state.inspection || !state.inspection.ok) {
    return false;
  }
  const eff = getEffectiveSave(state);
  if (!eff.canSave || eff.exceedsBlobFallbackLimit) {
    return false;
  }
  if (state.inspection.confidence === "STRUCTURE_ONLY" && !state.structureAcknowledged) {
    return false;
  }
  return true;
}

export function getSaveBlockReason(state) {
  if (state.phase !== "ready" || !state.inspection || !state.inspection.ok) {
    return "not-ready";
  }
  const eff = getEffectiveSave(state);
  if (eff.exceedsBlobFallbackLimit) {
    return "exceeds-blob-limit";
  }
  if (state.inspection.confidence === "STRUCTURE_ONLY" && !state.structureAcknowledged) {
    return "needs-structure-ack";
  }
  return null;
}

export function isExceedingBlobLimit(state) {
  if (!state.inspection || !state.inspection.ok) return false;
  return getEffectiveSave(state).exceedsBlobFallbackLimit;
}
