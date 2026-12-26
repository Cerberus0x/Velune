# Apate V1 Offline Restorer (`1.0.0-rc.1`) Guide

> Tool ID: `apate-v1-restorer`  
> Version: `1.0.0-rc.1` (Release Candidate — not a formal release)  
> Target Format: `Legacy V1` (Windows Apate v1.4.x / Android 1.0)  
> Deliverable: `apate-v1-restorer-offline-1.0.0-rc.1.html`

## 1. Security Boundary & Important Notices

- **Legacy V1 is file disguise, NOT cryptographic encryption.** No password is required, and there is no trusted built-in full-file original digest.
- **Local offline processing vs cloud sync:** This single HTML file contains zero external scripts, zero external fonts, zero telemetry, and zero network requests. All file reading and processing happen locally in the browser. However, if you save downloaded plaintext output into a cloud-synced folder (iCloud Drive, OneDrive, Google Drive, Dropbox, etc.), the plaintext file may be independently synced by that storage provider.
- **Save-only, single-layer, no auto-open:** The tool never modifies the source file in place, never strips two layers automatically, and never opens the saved output automatically. For nested disguises, manually pick the newly saved intermediate file and run once more.
- **No original filename stored:** Legacy V1 does not store the original filename inside the file: if the disguised file was renamed, the original name cannot be recovered; the file extension is only used to suggest an output name (stripping the last suffix or appending `.restored`) and never affects format detection or byte restoration.
- **All direct browser filesystem write/delete APIs are disabled:**
  - `showSaveFilePicker()` can pre-truncate an existing file before `isSameEntry()` returns;
  - `showDirectoryPicker()` non-atomic check-then-create lacks exclusive-create ownership guarantees, allowing concurrent TOCTOU overwrites or accidental `removeEntry()` deletion of another task's finished output;
  - Version `1.0.0-rc.1` therefore disables and removes `showSaveFilePicker`, `showDirectoryPicker`, `getFileHandle`, `createWritable`, and `removeEntry` completely (**0 references, 0 calls** in the delivered HTML).
  - **Sole active delivery path:** bounded Blob download (`blob-download-bounded`, strict cap: `256 MiB`).

## 2. Offline Cold-Start Usage

1. Save `apate-v1-restorer-offline-1.0.0-rc.1.html` to local storage.
2. Verify its SHA-256 checksum (see Section 5).
3. Disconnect from the network (recommended for verification) and open the file directly via `file://` in a fresh browser profile or incognito/private window.
4. Drag and drop or select a file, then review the read-only inspection result:
   - `KNOWN_MASK`: header matches one of the 5 built-in masks (`ONE_KEY` / `JPG` / `MOV` / `MP4` / `EXE`). Still has no full-file original digest.
   - `STRUCTURE_ONLY`: matches the 4-byte trailer equation only. **May be an ordinary file, carries false-positive risk, and has no original digest.** You must explicitly check the confirmation box to unlock the download button.
5. Edit the **Suggested download filename** field if desired (the browser download manager determines the final saved name).
6. Click **Download 1 Layer (Browser-managed)**. You can click **Cancel** during processing to abort.
7. Check the outcome carefully:
   - **Download initiated (`download_initiated`):** indicates only that the browser download was triggered; verify the saved file and final filename in your browser downloads. The displayed SHA-256 covers only the generated output bytes.
   - **Cancellation vs error separation:** only genuine user cancellations or explicit picker cancellations enter the cancelled view. Unexpected lower-layer errors (including unexpected `AbortError` without a user cancel request) are reported as errors.
   - **5-stage leftover reporting:** whenever target creation is unconfirmed (`possible_leftover` or `cleanupVerified: false`), the UI displays a manual-inspection warning; unopened streams never claim that a write stream was aborted.

## 3. Capability Tiers

| Capability | Sole Active Mode (`blob-download-bounded`) | Direct Browser File/Folder Writes |
| --- | --- | --- |
| Save method | Bounded Blob download (strict cap: `256 MiB`; larger estimates refused with `EXCEEDS_BLOB_FALLBACK_LIMIT`; blocked/throwing clicks report `DOWNLOAD_BLOCKED`) | Disabled in `1.0.0-rc.1` (`no-atomic-exclusive-create`) |
| Overwrite & source guard | Browser download manager creates an independent copy without overwriting, truncating, or deleting the source file or any concurrent output | — |
| Execution engine | Inline Blob Worker (off main thread); lossless fallback to chunked main-thread async execution if `file://` blocks Blob Workers (progress & cancel preserved) | — |

## 4. Restricted Platforms & CLI / Android Alternative

- All browsers in `1.0.0-rc.1` use bounded Blob download capped at **256 MiB**. Larger estimated outputs are refused before buffering to prevent exhausting memory.
- For Legacy V1 files larger than 256 MiB, or in browsers/WebViews that block Blob downloads, use a companion desktop CLI or the Android app for offline restoration.
- Consult `compatibility.json` for exact verified rows bound to this HTML SHA-256. Any environment marked `NOT_RUN` has not been verified for this exact artifact.

## 5. Checksum Verification

Run inside `dist/1.0.0-rc.1/`:

- **macOS**:
  ```sh
  shasum -a 256 -c SHA256SUMS
  ```
- **Linux**:
  ```sh
  sha256sum -c SHA256SUMS
  ```
- **Windows (PowerShell)**:
  ```powershell
  Get-FileHash -Algorithm SHA256 .\apate-v1-restorer-offline-1.0.0-rc.1.html
  ```
  Compare the resulting hex digest against `SHA256SUMS` / `manifest.json`.

## 6. Package Contents

- `apate-v1-restorer-offline-1.0.0-rc.1.html` — Single-file offline restorer
- `manifest.json` — Tool ID, version, file size, SHA-256, and format compatibility metadata
- `SHA256SUMS` — SHA-256 checksums for package files
- `README-zh-CN.md` / `README-en.md` — Bilingual instructions
- `compatibility.json` — Evidence-bound verified and `NOT_RUN` compatibility matrix
