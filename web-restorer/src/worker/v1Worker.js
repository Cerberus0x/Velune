/**
 * Background Worker wrapper and lossless main-thread chunked fallback runner
 * for Apate Legacy V1 inspection and single-layer restoration.
 *
 * Design:
 * - Both Worker execution and main-thread fallback share the exact same `inspectLegacyV1`
 *   and `revealOneLayer` implementation from `../core/v1.js`.
 * - Worker-to-main chunk streaming uses per-chunk acknowledgement (`chunk` -> `chunk-ack`)
 *   with Transferable ArrayBuffers (zero-copy) so in-flight memory stays bounded to ~1 MiB.
 * - On `file://` or browsers that block inline Blob Workers (synchronously or via async error),
 *   `createV1WorkerRunner` automatically degrades to chunked main-thread async mode with zero errors.
 */

import {
  LegacyV1Error,
  createAbortError,
  createBlobSource,
  inspectLegacyV1,
  isAbortError,
  revealOneLayer,
} from "../core/v1.js";

export const V1_WORKER_PROTOCOL_VERSION = 1;

const WORKER_PROBE_TIMEOUT_MS = 1500;

/**
 * Serialize an error across postMessage boundaries.
 * @param {unknown} err
 * @returns {{ name: string, code: string, messageKey: string, message: string }}
 */
function serializeError(err) {
  if (isAbortError(err)) {
    return {
      name: "AbortError",
      code: "ABORTED",
      messageKey: "errorCodes.ABORTED",
      message: err instanceof Error ? err.message : "Operation aborted",
    };
  }
  if (err && typeof err === "object") {
    return {
      name: typeof err.name === "string" ? err.name : "Error",
      code: typeof err.code === "string" ? err.code : "WORKER_ERROR",
      messageKey:
        typeof err.messageKey === "string" ? err.messageKey : "errorCodes.WORKER_ERROR",
      message: typeof err.message === "string" ? err.message : String(err),
    };
  }
  return {
    name: "Error",
    code: "WORKER_ERROR",
    messageKey: "errorCodes.WORKER_ERROR",
    message: String(err),
  };
}

/**
 * Reconstruct an Error / AbortError / LegacyV1Error from serialized worker payload.
 * @param {{ name?: string, code?: string, messageKey?: string, message?: string }} payload
 * @returns {Error}
 */
function deserializeError(payload) {
  if (!payload || typeof payload !== "object") {
    return new LegacyV1Error("WORKER_ERROR", "errorCodes.WORKER_ERROR", "Unknown worker error");
  }
  if (payload.name === "AbortError" || payload.code === "ABORTED") {
    return createAbortError(payload.message || "Operation aborted");
  }
  return new LegacyV1Error(
    payload.code || "WORKER_ERROR",
    payload.messageKey || "errorCodes.WORKER_ERROR",
    payload.message || "Worker operation failed",
  );
}

/**
 * Resolve either a File/Blob or an already-constructed readRange source.
 * @param {Blob | { size: number, name?: string, readRange: Function }} fileOrSource
 * @param {string} [nameOverride]
 */
function normalizeSource(fileOrSource, nameOverride) {
  if (fileOrSource && typeof fileOrSource.readRange === "function") {
    return fileOrSource;
  }
  const source = createBlobSource(fileOrSource);
  if (typeof nameOverride === "string" && nameOverride.length > 0 && !source.name) {
    return { ...source, name: nameOverride };
  }
  return source;
}

/**
 * Attach Legacy V1 message handlers (`ping`, `inspect`, `reveal`, `chunk-ack`, `cancel`)
 * to a Web Worker global scope (or mock worker scope in tests).
 *
 * @param {{ postMessage: Function, addEventListener?: Function, onmessage?: Function | null }} scope
 * @returns {() => void} detach function
 */
export function attachV1Worker(scope) {
  /** @type {Map<number, { controller: AbortController, pendingAck: { seq: number, resolve: Function, reject: Function } | null }>} */
  const activeTasks = new Map();

  function abortTask(id) {
    const task = activeTasks.get(id);
    if (!task) {
      return;
    }
    task.controller.abort();
    if (task.pendingAck) {
      const pending = task.pendingAck;
      task.pendingAck = null;
      pending.reject(createAbortError("Worker task cancelled"));
    }
  }

  function handleMessage(event) {
    const msg = event && event.data ? event.data : event;
    if (!msg || typeof msg !== "object") {
      return;
    }

    const { id, type } = msg;

    if (type === "ping") {
      scope.postMessage({ id, type: "pong", protocolVersion: V1_WORKER_PROTOCOL_VERSION });
      return;
    }

    if (type === "cancel") {
      if (typeof id === "number") {
        abortTask(id);
      } else {
        for (const taskId of activeTasks.keys()) {
          abortTask(taskId);
        }
      }
      return;
    }

    if (type === "chunk-ack") {
      const task = activeTasks.get(id);
      if (task && task.pendingAck && task.pendingAck.seq === msg.seq) {
        const pending = task.pendingAck;
        task.pendingAck = null;
        if (msg.ok === false) {
          pending.reject(deserializeError(msg.error));
        } else {
          pending.resolve();
        }
      }
      return;
    }

    if (type === "inspect") {
      const controller = new AbortController();
      activeTasks.set(id, { controller, pendingAck: null });
      (async () => {
        try {
          const source = normalizeSource(msg.file, msg.name);
          const result = await inspectLegacyV1(source, { signal: controller.signal });
          scope.postMessage({ id, type: "inspect-result", result });
        } catch (err) {
          if (isAbortError(err)) {
            scope.postMessage({ id, type: "aborted" });
          } else {
            scope.postMessage({ id, type: "error", error: serializeError(err) });
          }
        } finally {
          activeTasks.delete(id);
        }
      })();
      return;
    }

    if (type === "reveal") {
      const controller = new AbortController();
      const taskState = { controller, pendingAck: null };
      activeTasks.set(id, taskState);

      (async () => {
        try {
          const source = normalizeSource(msg.file, msg.name);
          let seq = 0;

          const sink = {
            write(chunk) {
              if (controller.signal.aborted) {
                throw createAbortError("Worker reveal aborted");
              }
              const currentSeq = seq;
              seq += 1;
              const transferable =
                chunk.byteOffset === 0 && chunk.byteLength === chunk.buffer.byteLength
                  ? chunk
                  : chunk.slice();

              return new Promise((resolve, reject) => {
                if (controller.signal.aborted) {
                  reject(createAbortError("Worker reveal aborted"));
                  return;
                }
                taskState.pendingAck = { seq: currentSeq, resolve, reject };
                scope.postMessage(
                  {
                    id,
                    type: "chunk",
                    seq: currentSeq,
                    chunk: transferable,
                  },
                  [transferable.buffer],
                );
              });
            },
          };

          const result = await revealOneLayer(source, msg.inspection, sink, {
            signal: controller.signal,
            blockSize: msg.blockSize,
            onProgress(progress) {
              scope.postMessage({ id, type: "progress", progress });
            },
          });

          scope.postMessage({ id, type: "reveal-result", result });
        } catch (err) {
          if (isAbortError(err)) {
            scope.postMessage({ id, type: "aborted" });
          } else {
            scope.postMessage({ id, type: "error", error: serializeError(err) });
          }
        } finally {
          taskState.pendingAck = null;
          activeTasks.delete(id);
        }
      })();
    }
  }

  if (typeof scope.addEventListener === "function") {
    scope.addEventListener("message", handleMessage);
    return () => {
      if (typeof scope.removeEventListener === "function") {
        scope.removeEventListener("message", handleMessage);
      }
    };
  }
  scope.onmessage = handleMessage;
  return () => {
    if (scope.onmessage === handleMessage) {
      scope.onmessage = null;
    }
  };
}

/**
 * Create a main-thread chunked async runner (used directly or as lossless fallback when
 * `file://` or browser security policy disables Web Workers).
 *
 * @param {'blocked' | 'unavailable' | 'runtime' | null} [reason]
 */
export function createMainThreadRunner(reason = "unavailable") {
  const engine = { mode: "main", reason };
  return {
    get mode() {
      return "main-thread";
    },
    get engine() {
      return { ...engine };
    },
    async ready() {
      return { ...engine };
    },
    async inspect(fileOrSource, options = {}) {
      const source = normalizeSource(fileOrSource, options.name);
      return inspectLegacyV1(source, {
        signal: options.signal,
        yieldToMain: true,
      });
    },
    async revealOneLayer(fileOrSource, inspection, sink, options = {}) {
      const source = normalizeSource(fileOrSource, options.name);
      return revealOneLayer(source, inspection, sink, {
        signal: options.signal,
        onProgress: options.onProgress,
        blockSize: options.blockSize,
        yieldToMain: true,
      });
    },
    terminate() {
      // No background resources to release in main-thread mode.
    },
  };
}

/**
 * Create a Legacy V1 execution runner that prefers a Web Worker (via `workerSource`, `workerUrl`,
 * or custom `createWorker`) and seamlessly degrades to chunked main-thread async execution
 * whenever Workers are unavailable or blocked (such as `file://` cold starts).
 *
 * @param {{
 *   workerSource?: string,
 *   workerUrl?: string | URL,
 *   workerOptions?: WorkerOptions,
 *   createWorker?: () => Worker,
 *   preferWorker?: boolean,
 *   probeTimeoutMs?: number,
 *   env?: Record<string, any>,
 * }} [options]
 */
export function createV1WorkerRunner(options = {}) {
  const {
    workerSource,
    workerUrl,
    workerOptions,
    createWorker,
    preferWorker = true,
    probeTimeoutMs = WORKER_PROBE_TIMEOUT_MS,
    env = globalThis,
  } = options;

  let worker = null;
  let blobUrl = null;
  let nextTaskId = 1;
  let engine = { mode: "pending", reason: null };
  let readyPromise = null;
  let terminated = false;

  /** @type {Map<number, {
   *   type: string,
   *   resolve: Function,
   *   reject: Function,
   *   sink?: { write: (chunk: Uint8Array) => Promise<void> | void },
   *   onProgress?: Function,
   *   cleanupAbort?: () => void,
   * }>} */
  const pending = new Map();

  function cleanupBlobUrl() {
    if (blobUrl) {
      const urlApi = env?.URL || globalThis.URL;
      if (urlApi && typeof urlApi.revokeObjectURL === "function") {
        try {
          urlApi.revokeObjectURL(blobUrl);
        } catch {
          // Best-effort cleanup.
        }
      }
      blobUrl = null;
    }
  }

  function downgradeToMain(reason, failPendingError) {
    if (worker) {
      try {
        worker.terminate();
      } catch {
        // Best-effort cleanup.
      }
      worker = null;
    }
    cleanupBlobUrl();
    engine = { mode: "main", reason };

    if (failPendingError) {
      for (const [id, entry] of pending.entries()) {
        pending.delete(id);
        if (entry.cleanupAbort) {
          entry.cleanupAbort();
        }
        entry.reject(failPendingError);
      }
    }
  }

  function handleWorkerMessage(event) {
    const msg = event && event.data ? event.data : event;
    if (!msg || typeof msg !== "object") {
      return;
    }
    const entry = pending.get(msg.id);
    if (!entry) {
      return;
    }

    if (msg.type === "pong") {
      pending.delete(msg.id);
      entry.resolve(msg);
      return;
    }

    if (msg.type === "progress") {
      if (entry.onProgress) {
        entry.onProgress(msg.progress);
      }
      return;
    }

    if (msg.type === "chunk") {
      (async () => {
        try {
          if (!entry.sink) {
            throw new LegacyV1Error("WORKER_ERROR", "errorCodes.WORKER_ERROR", "Missing sink");
          }
          const chunk =
            msg.chunk instanceof Uint8Array ? msg.chunk : new Uint8Array(msg.chunk);
          await entry.sink.write(chunk);
          if (worker) {
            worker.postMessage({ id: msg.id, type: "chunk-ack", seq: msg.seq, ok: true });
          }
        } catch (err) {
          if (worker) {
            worker.postMessage({
              id: msg.id,
              type: "chunk-ack",
              seq: msg.seq,
              ok: false,
              error: serializeError(err),
            });
          }
        }
      })();
      return;
    }

    pending.delete(msg.id);
    if (entry.cleanupAbort) {
      entry.cleanupAbort();
    }

    if (msg.type === "inspect-result" || msg.type === "reveal-result") {
      entry.resolve(msg.result);
    } else if (msg.type === "aborted") {
      entry.reject(createAbortError("Operation aborted"));
    } else if (msg.type === "error") {
      entry.reject(deserializeError(msg.error));
    }
  }

  function initWorker() {
    if (readyPromise) {
      return readyPromise;
    }

    readyPromise = (async () => {
      if (terminated) {
        engine = { mode: "main", reason: "unavailable" };
        return { ...engine };
      }

      if (!preferWorker) {
        engine = { mode: "main", reason: "unavailable" };
        return { ...engine };
      }

      const WorkerCtor = env?.Worker;
      const BlobCtor = env?.Blob;
      const urlApi = env?.URL;

      if (!createWorker && typeof WorkerCtor !== "function") {
        engine = { mode: "main", reason: "unavailable" };
        return { ...engine };
      }

      if (!createWorker && !workerUrl && (!workerSource || typeof BlobCtor !== "function" || !urlApi || typeof urlApi.createObjectURL !== "function")) {
        engine = { mode: "main", reason: "unavailable" };
        return { ...engine };
      }

      let instance;
      try {
        if (typeof createWorker === "function") {
          instance = createWorker();
        } else if (workerUrl) {
          instance = new WorkerCtor(workerUrl, workerOptions);
        } else {
          const blob = new BlobCtor([workerSource], { type: "application/javascript" });
          blobUrl = urlApi.createObjectURL(blob);
          instance = new WorkerCtor(blobUrl, workerOptions);
        }
      } catch {
        cleanupBlobUrl();
        engine = { mode: "main", reason: "blocked" };
        return { ...engine };
      }

      worker = instance;

      const pingId = nextTaskId;
      nextTaskId += 1;

      const probeOk = await new Promise((resolve) => {
        let settled = false;
        const finish = (ok, failReason) => {
          if (settled) {
            return;
          }
          settled = true;
          clearTimeout(timer);
          pending.delete(pingId);
          if (!ok) {
            downgradeToMain(failReason);
          }
          resolve(ok);
        };

        const timer = setTimeout(() => {
          finish(false, "blocked");
        }, probeTimeoutMs);

        pending.set(pingId, {
          type: "ping",
          resolve: () => finish(true, null),
          reject: () => finish(false, "runtime"),
        });

        const onError = () => {
          if (!settled) {
            finish(false, "blocked");
          } else {
            downgradeToMain(
              "runtime",
              new LegacyV1Error(
                "WORKER_ERROR",
                "errorCodes.WORKER_ERROR",
                "Background worker crashed; switched to main-thread mode",
              ),
            );
          }
        };

        if (typeof instance.addEventListener === "function") {
          instance.addEventListener("message", handleWorkerMessage);
          instance.addEventListener("error", onError);
        } else {
          instance.onmessage = handleWorkerMessage;
          instance.onerror = onError;
        }

        try {
          instance.postMessage({ id: pingId, type: "ping" });
        } catch {
          finish(false, "blocked");
        }
      });

      if (probeOk && !terminated) {
        engine = { mode: "worker", reason: null };
      }
      return { ...engine };
    })();

    return readyPromise;
  }

  /**
   * Check whether `fileOrSource` can be structured-cloned into a Web Worker (Blob / File).
   * Custom JS object sources (e.g. Node file-descriptor sources or virtual >4 GiB sources)
   * run directly on the shared core without cloning functions.
   */
  function canSendToWorker(fileOrSource) {
    const BlobCtor = env?.Blob || globalThis.Blob;
    return Boolean(worker && typeof BlobCtor === "function" && fileOrSource instanceof BlobCtor);
  }

  return {
    get mode() {
      return engine.mode === "worker" ? "worker" : "main-thread";
    },
    get engine() {
      return { ...engine };
    },
    async ready() {
      return initWorker();
    },
    async inspect(fileOrSource, inspectOptions = {}) {
      const signal = inspectOptions?.signal;
      if (signal && signal.aborted) {
        throw createAbortError();
      }
      await initWorker();

      if (!canSendToWorker(fileOrSource)) {
        const source = normalizeSource(fileOrSource, inspectOptions?.name);
        return inspectLegacyV1(source, { signal, yieldToMain: true });
      }

      const id = nextTaskId;
      nextTaskId += 1;

      return new Promise((resolve, reject) => {
        const onAbort = () => {
          if (worker) {
            worker.postMessage({ id, type: "cancel" });
          }
        };
        const cleanupAbort = () => {
          if (signal && typeof signal.removeEventListener === "function") {
            signal.removeEventListener("abort", onAbort);
          }
        };
        if (signal && typeof signal.addEventListener === "function") {
          signal.addEventListener("abort", onAbort, { once: true });
        }

        pending.set(id, { type: "inspect", resolve, reject, cleanupAbort });
        try {
          worker.postMessage({
            id,
            type: "inspect",
            file: fileOrSource,
            name: inspectOptions?.name || fileOrSource.name || "",
          });
        } catch (err) {
          pending.delete(id);
          cleanupAbort();
          reject(err);
        }
      });
    },

    async revealOneLayer(fileOrSource, inspection, sink, revealOptions = {}) {
      const signal = revealOptions?.signal;
      if (signal && signal.aborted) {
        throw createAbortError();
      }
      await initWorker();

      if (!canSendToWorker(fileOrSource)) {
        const source = normalizeSource(fileOrSource, revealOptions?.name);
        return revealOneLayer(source, inspection, sink, {
          signal,
          onProgress: revealOptions?.onProgress,
          blockSize: revealOptions?.blockSize,
          yieldToMain: true,
        });
      }

      const id = nextTaskId;
      nextTaskId += 1;

      return new Promise((resolve, reject) => {
        const onAbort = () => {
          if (worker) {
            worker.postMessage({ id, type: "cancel" });
          }
        };
        const cleanupAbort = () => {
          if (signal && typeof signal.removeEventListener === "function") {
            signal.removeEventListener("abort", onAbort);
          }
        };
        if (signal && typeof signal.addEventListener === "function") {
          signal.addEventListener("abort", onAbort, { once: true });
        }

        pending.set(id, {
          type: "reveal",
          resolve,
          reject,
          sink,
          onProgress: revealOptions?.onProgress,
          cleanupAbort,
        });

        try {
          worker.postMessage({
            id,
            type: "reveal",
            file: fileOrSource,
            name: revealOptions?.name || fileOrSource.name || "",
            inspection,
            blockSize: revealOptions?.blockSize,
          });
        } catch (err) {
          pending.delete(id);
          cleanupAbort();
          reject(err);
        }
      });
    },

    terminate() {
      terminated = true;
      downgradeToMain(
        "unavailable",
        createAbortError("Worker runner terminated"),
      );
    },
  };
}

// Automatically attach message handler when executing inside an actual Web Worker context.
if (
  typeof WorkerGlobalScope !== "undefined" &&
  typeof self !== "undefined" &&
  self instanceof WorkerGlobalScope
) {
  attachV1Worker(self);
}
