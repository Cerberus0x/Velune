# Velune 1.0

English · [简体中文](RELEASE-NOTES.zh-CN.md)

### Keep your trip together

Choose photos, videos and a journal, then set a password. Android saves a standard encrypted file. Record the recovery key and continue straight to the cover picker. Already have a standard file? Start with the cover option on the home screen.

### Pick a cover

Try a built-in cover or choose your own file. On the web, choose **Save standard encrypted file** for a separate .velune file without a cover. Existing .apate files open as they are. No renaming or re-encryption is needed.

Covers can be JPG (including JPEG), PNG, GIF, MP4, MOV, MKV or PDF. Progressive JPEGs work directly. For a motion or HDR photo, you can use the main image alone and keep the original intact. Everyone can see the cover, file size and time. Some files require a built-in cover. Use the included PDF template or a matching file. Encrypted attachments in MKV and PDF files can be saved separately.

### Open on another device

Always send the original through cloud drives and messaging apps. Compression, editing or saving a new version can remove the encrypted contents. Keep the standard file separately and reopen the transferred copy to check it.

Open the file in Velune with a password or recovery key. On Android, preview it directly or choose a local folder and pick the originals to export. Keep the key separately. If you lose both, start again with the originals. Files are processed on your device. Exported files are unencrypted and may sync with your cloud drive.

### Recover files in a terminal

Use `velune wrap` to add a cover, `velune verify` to check your copy and `velune export --dry-run` to preview an export. Existing scripts can still call `apate-cli`. See the [CLI guide](core/apate-cli/README.md).

### Before you start

- Legacy Apate 1.0 cannot open new encrypted files. Velune can restore legacy files.
- Velune for Android runs alongside the legacy app on 64-bit ARM devices with Android 8.0 or later. Encryption can continue in the background. If you switch apps, enter your password within 10 minutes of completion to view your recovery key. Open previews lock when you leave.
- For the web and offline editions, try Chrome or Edge on a Mac. Each standard encrypted file and each exported ZIP can be up to 128 MiB. MP4 and MOV covers can be up to 128 MiB. Other covers can be up to 32 MiB. Leave 2 KiB free within that limit for MKV and PDF. Save your files before leaving the page.
- A browser folder picker omits empty folders. Drag the whole folder onto the page to include them. If a file has no preview, export it and open it in another app.
