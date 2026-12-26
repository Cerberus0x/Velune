// Thin UI execution bridge built directly on p102-reader's v1Worker.js + save.js (R5).
// Uses bounded Blob download (`mode: 'blob-download-bounded'`, <= 256 MiB) as the sole active
// delivery path; all direct browser filesystem write/delete APIs are disabled.

import { createBlobSource } from "../core/v1.js";
import {
  MAX_BLOB_FALLBACK_BYTES,
  SAVE_ERROR_CODE,
  SAVE_TARGET_STATE,
  STREAMING_DISABLED_REASON,
  classifySaveLifecycleOutcome,
  detectSaveCapabilities,
  pickAndSaveReveal,
  resolveEffectiveSaveMode,
  validateTargetFileName,
} from "../io/save.js";
import { createV1WorkerRunner } from "../worker/v1Worker.js";

export {
  MAX_BLOB_FALLBACK_BYTES,
  SAVE_ERROR_CODE,
  SAVE_TARGET_STATE,
  STREAMING_DISABLED_REASON,
  classifySaveLifecycleOutcome,
  resolveEffectiveSaveMode,
  validateTargetFileName,
};

export function getSaveCapabilities() {
  if (typeof detectSaveCapabilities === "function") {
    return detectSaveCapabilities();
  }
  return {
    supportsStreamingSave: false,
    supportsDirectoryStream: false,
    streamingDisabledReason: STREAMING_DISABLED_REASON || "no-atomic-exclusive-create",
    maxBlobFallbackBytes: MAX_BLOB_FALLBACK_BYTES || 256 * 1024 * 1024,
    mode: "blob-download-bounded",
  };
}

export class ExecutionBridge {
  constructor(workerSource, onEngineChange) {
    this.onEngineChange = onEngineChange || (() => {});
    this.engine = { mode: "pending", reason: null };
    this.runner = createV1WorkerRunner({
      workerSource: workerSource || undefined,
      preferWorker: Boolean(workerSource),
      probeTimeoutMs: 1200,
    });
  }

  _syncEngine() {
    const next = this.runner.engine;
    if (next.mode !== this.engine.mode || next.reason !== this.engine.reason) {
      this.engine = next;
      this.onEngineChange(next);
    }
    return next;
  }

  async ensureEngine() {
    await this.runner.ready();
    return this._syncEngine();
  }

  async inspect(file, options = {}) {
    await this.ensureEngine();
    try {
      return await this.runner.inspect(file, {
        name: file.name,
        signal: options.signal,
      });
    } finally {
      this._syncEngine();
    }
  }

  async saveReveal({ file, sourceHandle, inspection, suggestedName, signal, onProgress }) {
    await this.ensureEngine();
    const source = createBlobSource(file);

    try {
      return await pickAndSaveReveal({
        source,
        sourceHandle: sourceHandle || null,
        inspection,
        suggestedName,
        signal,
        onProgress,
        // Pass the original File/Blob to the worker runner so `instanceof Blob` succeeds
        // and chunk decoding executes off the main thread when Blob Workers are enabled.
        revealOneLayer: (_src, currentInspection, sink, revealOpts) =>
          this.runner.revealOneLayer(file, currentInspection, sink, {
            name: file.name,
            signal: revealOpts?.signal,
            onProgress: revealOpts?.onProgress,
          }),
      });
    } finally {
      this._syncEngine();
    }
  }

  dispose() {
    this.runner.terminate();
  }
}
