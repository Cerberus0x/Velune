# Notice

Velune includes a GPL-3.0-or-later adaptation of Windows Apate for legacy files.

- Upstream: https://github.com/rippod/apate
- Upstream revision: `6d4821016f781386e5b4cf3a95ced5ee8ec4634f`

It retains the Windows Apate Legacy V1 binary layout and fixed built-in masks for compatibility. Android-specific SAF access, crash-recovery journaling, and the Compose UI are new implementation work. See `LICENSE` for the GNU GPL v3 text.

Bundled UI fonts are distributed under the SIL Open Font License 1.1:

- Noto Sans SC — `licenses/fonts/NotoSansSC-OFL.txt`
- Inter — `licenses/fonts/Inter-OFL.txt`
- Outfit — `licenses/fonts/Outfit-OFL.txt`
- Space Mono — `licenses/fonts/SpaceMono-OFL.txt`

AndroidX ExifInterface 1.4.1 is used to display photos in the correct orientation.
Copyright The Android Open Source Project. Licensed under the Apache License, Version 2.0.
See https://www.apache.org/licenses/LICENSE-2.0 and the third-party notices distributed with the release.
