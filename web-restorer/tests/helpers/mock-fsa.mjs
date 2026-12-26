/**
 * In-memory File System Access mocks used by the P1-02-R4 permanent regressions.
 *
 * The directory mock creates real 0 B entries on `getFileHandle(name, { create: true })`
 * (matching Chromium's observable behavior) and tracks every probe/create/write/abort/remove
 * call so tests can prove the source file and pre-existing directory entries are untouched.
 *
 * The `showSaveFilePicker` trap reproduces Chromium 159 / FSA §3.4 behavior: when called it
 * truncates the backing source from 11 B to 0 B BEFORE returning a handle. Any accidental
 * call is therefore immediately visible both via the call counter and via the mutated source.
 */

export function makeDomError(name, message) {
  const err = new Error(message || name);
  err.name = name;
  return err;
}

function toEntry(value) {
  if (value instanceof Uint8Array) {
    return { kind: "file", bytes: Uint8Array.from(value) };
  }
  if (value && typeof value === "object") {
    if (value.kind === "dir") {
      return { kind: "dir" };
    }
    if (value.kind === "file") {
      return {
        kind: "file",
        bytes: Uint8Array.from(value.bytes || new Uint8Array(0)),
      };
    }
  }
  throw new TypeError("Unsupported mock directory entry shape");
}

/**
 * Create an in-memory FileSystemDirectoryHandle stand-in.
 *
 * @param {{
 *   name?: string,
 *   initialEntries?: Record<string, Uint8Array | { kind: 'dir' } | { kind: 'file', bytes?: Uint8Array }>,
 *   removeEntryMode?: 'ok' | 'throw' | 'missing',
 *   targetIsSameEntry?: boolean | 'throw' | ((candidate: unknown) => boolean | Promise<boolean>),
 *   omitTargetIsSameEntry?: boolean,
 *   createWritableMode?: 'ok' | 'throw' | ((ctx: object) => void | Promise<void>),
 *   writeMode?: 'ok' | 'throw',
 *   closeMode?: 'ok' | 'throw',
 *   abortMode?: 'ok' | 'throw' | ((ctx: object) => void | Promise<void>),
 *   omitCreateWritable?: boolean,
 *   onCreateTarget?: ((ctx: object) => void | Promise<void>) | null,
 *   onProbe?: ((ctx: object) => void | Promise<void>) | null,
 *   onWrite?: ((ctx: object) => void | Promise<void>) | null,
 *   onAbort?: ((ctx: object) => void | Promise<void>) | null,
 *   onRemoveEntry?: ((ctx: object) => void | Promise<void>) | null,
 * }} [options]
 */
export function createMockDirectory({
  name = "output-folder",
  initialEntries = {},
  removeEntryMode = "ok",
  targetIsSameEntry = false,
  omitTargetIsSameEntry = false,
  createWritableMode = "ok",
  writeMode = "ok",
  closeMode = "ok",
  abortMode = "ok",
  omitCreateWritable = false,
  onCreateTarget = null,
  onProbe = null,
  onWrite = null,
  onAbort = null,
  onRemoveEntry = null,
} = {}) {
  const entries = new Map();
  for (const [entryName, value] of Object.entries(initialEntries)) {
    entries.set(entryName, toEntry(value));
  }

  const counters = {
    getFileHandleCalls: [],
    probeCalls: 0,
    createTrueCalls: 0,
    createWritableCalls: 0,
    writeCalls: 0,
    closeCalls: 0,
    abortCalls: 0,
    removeEntryCalls: 0,
    isSameEntryCalls: 0,
  };

  const dir = {
    name,
    kind: "directory",
    entries,
    counters,
    hasEntry(entryName) {
      return entries.has(entryName);
    },
    getEntry(entryName) {
      return entries.get(entryName) || null;
    },
    getFileBytes(entryName) {
      const entry = entries.get(entryName);
      if (!entry || entry.kind !== "file") {
        return null;
      }
      return Uint8Array.from(entry.bytes);
    },
    getEntryCount() {
      return entries.size;
    },
  };

  function makeFileHandle(entryName, entry) {
    const handle = {
      kind: "file",
      name: entryName,
    };

    if (!omitTargetIsSameEntry) {
      handle.isSameEntry = async (candidate) => {
        counters.isSameEntryCalls += 1;
        if (targetIsSameEntry === "throw") {
          throw new Error("mock isSameEntry failure");
        }
        if (typeof targetIsSameEntry === "function") {
          return await targetIsSameEntry(candidate, {
            entryName,
            entry,
            dir,
            counters,
          });
        }
        if (
          targetIsSameEntry &&
          typeof targetIsSameEntry === "object" &&
          typeof targetIsSameEntry.throw === "string"
        ) {
          throw new Error(targetIsSameEntry.throw);
        }
        return targetIsSameEntry;
      };
    }

    if (!omitCreateWritable) {
      handle.createWritable = async () => {
        counters.createWritableCalls += 1;
        if (createWritableMode === "throw") {
          throw new Error("mock createWritable failure");
        }
        if (typeof createWritableMode === "function") {
          await createWritableMode({ entryName, entry, dir, counters });
        }

        let chunks = [];
        return {
          async write(chunk) {
            counters.writeCalls += 1;
            if (writeMode === "throw") {
              throw new Error("mock write failure");
            }
            if (writeMode && typeof writeMode === "object" && writeMode.throw) {
              throw new Error(writeMode.throw);
            }
            chunks.push(Uint8Array.from(chunk));
            if (onWrite) {
              await onWrite({ chunk, entryName, entry, dir, counters });
            }
          },
          async close() {
            counters.closeCalls += 1;
            if (closeMode === "throw") {
              throw new Error("mock close failure");
            }
            const total = chunks.reduce((sum, chunk) => sum + chunk.byteLength, 0);
            const out = new Uint8Array(total);
            let offset = 0;
            for (const chunk of chunks) {
              out.set(chunk, offset);
              offset += chunk.byteLength;
            }
            entry.bytes = out;
            chunks = [];
          },
          abort() {
            counters.abortCalls += 1;
            if (abortMode === "throw") {
              throw new Error("mock abort failure");
            }
            if (abortMode && typeof abortMode === "object" && abortMode.throw) {
              throw new Error(abortMode.throw);
            }
            if (typeof abortMode === "function") {
              const maybePromise = abortMode({ entryName, entry, dir, counters });
              return Promise.resolve(maybePromise).then(() => {
                chunks = [];
                return onAbort
                  ? onAbort({ entryName, entry, dir, counters })
                  : undefined;
              });
            }
            chunks = [];
            if (onAbort) {
              return Promise.resolve(
                onAbort({ entryName, entry, dir, counters }),
              );
            }
            return Promise.resolve();
          },
        };
      };
    }

    return handle;
  }

  dir.handle = {
    kind: "directory",
    name,
    async getFileHandle(entryName, options = {}) {
      const create = Boolean(options && options.create);
      counters.getFileHandleCalls.push({ name: entryName, create });

      if (!create) {
        counters.probeCalls += 1;
        if (onProbe) {
          await onProbe({ entryName, dir, counters });
        }
        const entry = entries.get(entryName);
        if (!entry) {
          throw makeDomError("NotFoundError", `Entry not found: ${entryName}`);
        }
        if (entry.kind !== "file") {
          throw makeDomError(
            "TypeMismatchError",
            `Entry is a directory, not a file: ${entryName}`,
          );
        }
        return makeFileHandle(entryName, entry);
      }

      counters.createTrueCalls += 1;
      const existing = entries.get(entryName);
      let entry;
      if (existing) {
        if (existing.kind !== "file") {
          throw makeDomError(
            "TypeMismatchError",
            `Entry is a directory, not a file: ${entryName}`,
          );
        }
        entry = existing;
      } else {
        // Real 0 B entry in the simulated output directory.
        entry = { kind: "file", bytes: new Uint8Array(0), createdByMock: true };
        entries.set(entryName, entry);
      }
      const handle = makeFileHandle(entryName, entry);
      if (onCreateTarget) {
        await onCreateTarget({ entryName, entry, dir, handle, counters });
      }
      return handle;
    },
  };

  if (removeEntryMode !== "missing") {
    dir.handle.removeEntry = async (entryName) => {
      counters.removeEntryCalls += 1;
      if (removeEntryMode === "throw") {
        throw new Error("mock removeEntry failure");
      }
      if (removeEntryMode && typeof removeEntryMode === "object" && removeEntryMode.throw) {
        throw new Error(removeEntryMode.throw);
      }
      if (onRemoveEntry) {
        await onRemoveEntry({ entryName, dir, counters });
      }
      const entry = entries.get(entryName);
      if (!entry) {
        throw makeDomError("NotFoundError", `Entry not found: ${entryName}`);
      }
      entries.delete(entryName);
    };
  }

  return dir;
}

/**
 * Create an env object suitable for `detectSaveCapabilities(env)` / `pickAndSaveReveal({ env })`.
 *
 * @param {{
 *   dir?: ReturnType<typeof createMockDirectory> | null,
 *   sourceDisk?: { bytes: Uint8Array } | null,
 *   directoryPickerMode?: 'ok' | 'abort' | 'throw',
 *   includeDirectoryPicker?: boolean,
 *   includeSaveFileTrap?: boolean,
 *   isSecureContext?: boolean,
 * }} [options]
 */
export function createDirectorySaveEnv({
  dir = null,
  sourceDisk = null,
  directoryPickerMode = "ok",
  includeDirectoryPicker = true,
  includeSaveFileTrap = true,
  isSecureContext = true,
} = {}) {
  const stats = {
    showDirectoryPickerCalls: 0,
    showSaveFilePickerCalls: 0,
    directoryPickerOptions: [],
    saveFilePickerOptions: [],
    trapTruncatedSource: false,
  };

  const env = { isSecureContext };

  if (includeDirectoryPicker) {
    env.showDirectoryPicker = async (options) => {
      stats.showDirectoryPickerCalls += 1;
      stats.directoryPickerOptions.push(options);
      if (directoryPickerMode === "abort") {
        const err = new Error("The user aborted a request.");
        err.name = "AbortError";
        throw err;
      }
      if (directoryPickerMode === "throw") {
        throw new Error("mock showDirectoryPicker failure");
      }
      if (!dir) {
        throw new Error("mock directory handle not configured");
      }
      return dir.handle;
    };
  }

  if (includeSaveFileTrap) {
    env.showSaveFilePicker = async (options) => {
      stats.showSaveFilePickerCalls += 1;
      stats.saveFilePickerOptions.push(options);
      // Chromium 159 / FSA §3.4: selector truncates the source before returning a handle.
      if (sourceDisk && sourceDisk.bytes) {
        sourceDisk.bytes = new Uint8Array(0);
        stats.trapTruncatedSource = true;
      }
      return {
        kind: "file",
        name: (options && options.suggestedName) || "truncated-target.bin",
        async isSameEntry() {
          return false;
        },
        async createWritable() {
          return {
            async write() {},
            async close() {},
            async abort() {},
          };
        },
      };
    };
  }

  return { env, stats };
}
