# Velune for the web

[Web app guide](VELUNE.md) · [版本说明](../RELEASE-NOTES.zh-CN.md) · [Release notes](../RELEASE-NOTES.md)

The web app and offline edition use the same Velune.html. Build with `npm run build:velune`. The historical standalone tool below only restores older files. Its published name and checksum stay intact.

New files without covers use .velune. Existing .apate files open as they are. No renaming or re-encryption is needed.

## Legacy reader reference

### Apate V1 Offline Restorer (`apate-v1-restorer`)

Standalone, zero-dependency, offline-first Web restorer for **Apate Legacy V1** disguised files (compatible with Windows Apate v1.4.x / Android 1.0).

## Security & Format Boundary

- **Legacy V1 is file disguise, NOT cryptographic encryption.** No password is required and there is no built-in full-file original digest.
- **No original filename stored.** Renaming the disguised file loses the original name permanently; the file extension is only used to suggest an output name (strip last suffix, or append `.restored`).
- **Strictly single-layer & bounded download only (`<= 256 MiB`).**
  - Direct browser filesystem write/delete APIs (`showSaveFilePicker`, `showDirectoryPicker`, `getFileHandle`, `createWritable`, `removeEntry`) are **completely disabled and unreachable** in `1.0.0-rc.1`: `showSaveFilePicker()` pre-truncates existing files before `isSameEntry()` returns, and `showDirectoryPicker()` non-atomic check-then-create lacks exclusive-create ownership guarantees, risking TOCTOU overwrites or cross-operation deletion.
  - The sole active delivery path is **bounded Blob download (`mode: "blob-download-bounded"`, capped at `256 MiB`)**. The browser download manager creates an independent copy without overwriting, truncating, or deleting the source file or any concurrent task output. Outputs exceeding `256 MiB` are rejected before buffering (`EXCEEDS_BLOB_FALLBACK_LIMIT`) with guidance to use a desktop CLI or Android tool.
  - Explicit 5-stage lifecycle tracking (`creationRequested`, `creationConfirmed`, `writableOpened`, `abortCompleted`, `removalConfirmed`) ensures unconfirmed creations always report `possible_leftover` (`cleanupVerified: false`), unopened streams never claim stream abortion, and unexpected lower-layer `AbortError` failures without a user cancel request are classified as errors (`WRITE_ERROR`) rather than user cancellations.
- **Local offline processing vs cloud sync.** The HTML bundle contains zero external scripts, stylesheets, fonts, analytics, or network calls and runs directly from `file://`. However, if you save the restored output into a cloud-synced folder (iCloud Drive, OneDrive, Google Drive, Dropbox, etc.), the plaintext file may be independently synced by that storage provider.

## Layout

- `src/core/` — Pure JS Legacy V1 constants, streaming SHA-256 (no `crypto.subtle` dependency), bounded inspector, and single-layer chunked decoder.
- `src/io/` — Bounded Blob download save layer (`blob-download-bounded`, 256 MiB cap, zero direct filesystem write/delete calls, 5-stage `classifySaveLifecycleOutcome` state machine).
- `src/worker/` — Inline Blob Worker wrapper with lossless main-thread chunked fallback when `file://` blocks Blob Workers.
- `src/ui/` — Bilingual (`zh-CN` / `en`) UI, Apate Cobalt Monolith dark theme (system font stack only, zero external fonts, zero canvas/webgl), editable suggested download filename, confirmation gates, progress/cancel flow, truthful 5-stage lifecycle alerts, and receipt view.
- `scripts/build-offline.mjs` — Zero-dependency Node bundler that inlines all modules and styles into a single self-contained offline HTML artifact (fails build on forbidden tokens, canvas/webgl, network APIs, any of the 5 disabled FSA write/delete API identifiers, or missing static/dynamic/parity i18n keys) and generates `manifest.json`, `SHA256SUMS`, and evidence-gated `compatibility.json` under `dist/1.0.0-rc.1/`.
- `dist/1.0.0-rc.1/` — Versioned offline deliverable package (`apate-v1-restorer-offline-1.0.0-rc.1.html`, `manifest.json`, `SHA256SUMS`, `README-zh-CN.md`, `README-en.md`, `compatibility.json`).

## Build

Requires Node.js (zero external npm build dependencies):

```sh
# Clean build (always emits all-NOT_RUN compatibility.json)
node web-restorer/scripts/build-offline.mjs

# Evidence-bound build (strictly verifies version, htmlBytes, and htmlSha256)
node web-restorer/scripts/build-offline.mjs --evidence /path/to/verified-evidence.json
```

Verify checksums:

```sh
cd web-restorer/dist/1.0.0-rc.1
shasum -a 256 -c SHA256SUMS   # macOS
sha256sum -c SHA256SUMS       # Linux
```

## Offline Cold-Start Usage

1. Download or copy `apate-v1-restorer-offline-1.0.0-rc.1.html` locally.
2. Disconnect from the network (optional, recommended for verification).
3. Open the file directly via `file://` in a modern browser (a fresh browser profile is recommended for verification).
4. Select a Legacy V1 file, review the inspection confidence (`KNOWN_MASK` vs `STRUCTURE_ONLY`), acknowledge the warning if `STRUCTURE_ONLY`, adjust the suggested download filename if needed, and initiate a single-layer bounded browser download (`<= 256 MiB`).
