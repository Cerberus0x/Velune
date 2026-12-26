English · [简体中文](README.zh-CN.md)

# Velune

A whole trip in one photo. Open it in a photo viewer and you see a sunset. Open it in Velune with your password and you can watch the moon rise, play a short film and read your journal.

[Download for Android](https://github.com/Cerberus0x/Velune/releases/download/velune-v1.0.0/Velune-1.0.0-arm64.apk) · [Get the offline web app](https://github.com/Cerberus0x/Velune/releases/download/velune-v1.0.0/Velune.html) · [CLI · macOS ARM64](https://github.com/Cerberus0x/Velune/releases/download/velune-v1.0.0/Velune-1.0.0-macOS-arm64.zip)

[What’s new in Velune 1.0](RELEASE-NOTES.md)

## Try the trip

1. Open **West of the lighthouse** in the web app. Pick a photo, a film or a document. Open the album and choose **Practice encrypting**.
2. Choose files or a folder and set a password. Keep your recovery key separately. Either can open the file. If you lose both, start again with the originals.
3. Choose a built-in cover or bring your own. Everyone can see the cover. To keep the encrypted file without a cover, save the standard .velune file. Existing .apate files open as they are. No renaming or re-encryption is needed.
4. **Always send the original file through cloud drives and messaging apps.** Compression or editing can remove the encrypted contents. Keep a separate standard file you’ve reopened and checked.

## Where to use it

| Edition | What you can do |
| --- | --- |
| [Android](android/VAULT.md) | Encrypt, disguise, open, preview and export. Requires Android 8.0 or later on 64-bit ARM |
| [Web and offline](web-restorer/VELUNE.md) | Encrypt and open files in a browser. Save the offline page once and double-click it without a connection |
| [Command line](core/apate-cli/README.md) | Encrypt, verify and export with `velune`. Existing scripts can keep using `apate-cli` |
| Legacy | Anyone can restore [Apate 1.0](https://github.com/Cerberus0x/Velune/releases/tag/v1.0) files without a password. See [Windows Apate 1.4.x compatibility](android/README.md) |

Files are processed on your device. Exports and ZIPs are unencrypted. Choose a local folder outside cloud sync to keep them on that device.

Try a JPG (including JPEG), PNG, GIF, MP4, MOV, MKV or PDF cover. Some files require a built-in cover. Use the included PDF template or a matching file. Anyone can extract the encrypted attachment from an MKV or PDF. Opening it still requires a password or recovery key. See the [release notes](RELEASE-NOTES.md).

## Build and credits

[Android build](android/README.md) · [Web build](web-restorer/VELUNE.md) · [Verification](verification/README.md)

Velune retains the legacy file layout and built-in masks from [rippod/apate](https://github.com/rippod/apate). Thanks to the original author and contributors. Licensed under [GPL-3.0-or-later](LICENSE). See [component and font notices](android/NOTICE.md).
