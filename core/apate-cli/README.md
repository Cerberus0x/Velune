English · [简体中文](README.zh-CN.md)

# Velune CLI

Check an encrypted file and recover its contents offline. Keep your originals.

Existing .apate files open as they are. No renaming or re-encryption is needed. Without `--out`, `create` and `extract-velune` save `Velune.velune` in the current folder. Existing files are never replaced. The earlier `extract-apate` command still works.

## Try a photo

On macOS or Linux, open a terminal in the folder containing your photo `sunset.jpg` and a cover `coast.jpg`. Run one line at a time. Enter your password at the hidden prompt and store the recovery key separately.

```sh
velune create --out trip.velune --with-recovery-key sunset.jpg
velune wrap --input trip.velune --cover coast.jpg --out journey.jpg
velune verify journey.jpg
velune ls trip.velune
velune export --dry-run --out-dir restored trip.velune
velune export --out-dir restored trip.velune
```

The first two commands save trip.velune and a copy with a photo cover, journey.jpg. Verify the covered copy, browse the original archive and review the export plan. The final command writes unencrypted copies. Choose a new local folder outside cloud sync.

- To use the matching recovery key, run `velune verify --recovery-key-file key.txt trip.velune`. A newly generated key cannot open an existing file.
- Use `inspect` for public details and `verify` to check the encrypted contents. The public cover is outside that check.
- Always send the original through cloud drives or messaging apps. Check the copy when it arrives.
- Use `wrap` with JPG, static PNG, GIF, MP4, MOV, MKV or a supported template PDF. Match the output extension to the cover. For the Windows recovery candidate, use credential files and a new local destination.
- For motion or HDR JPEGs, add `--jpeg-still` to `wrap` to keep the main picture without the appended clip or gain map. Photo metadata may stay visible. The original is unchanged.

## Build

From the product repository root, with Rust and the locked dependencies available, run the following command.

```sh
bash core/build-local.sh --offline -p apate-cli --bins
```

The two executables are in `core/target/release` or the release folder under `CARGO_TARGET_DIR`. Add that folder to your shell path or invoke the binaries directly. Both `velune` and `apate-cli` use the same implementation. Use `--version` to check the product version, `--help` for options or `--help-zh` for the Chinese guide.

## Scripts and assistants

Use `--json`, check the exit status and capture stdout and stderr separately. A failed verification can still produce a report on stdout. Human-readable text may change. Password files and pipes preserve trailing newlines. Keep recovery-key output, file listings and raw reads out of logs. Review names and conflicts with `export --dry-run` before writing.

> Check the local Velune version and work only with the files I select. Let me enter credentials privately on my device. Keep passwords, keys and file contents out of chat, command arguments and logs. Verify first and show me the export plan. Wait for my approval before writing to a new local folder. Keep the originals. Do not upload or overwrite files.
