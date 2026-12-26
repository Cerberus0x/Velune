# Velune 网页版与离线版

双击保存好的 Velune.html，就能在 Chrome 或 Edge 里开始。离开页面前先保存，切到后台会自动锁定。

在「灯塔以西」里选一种外观，打开旅行相册。来自官网的照片、影片和文档入口会直接打开月升照片、暮色短片和旅行日记。关闭预览后，可以浏览整本相册，也可以用这些示例练习加密。

加密后，选好封面，点「生成伪装文件」，再点「保存伪装文件」。部分动态照片可以点「只用静态画面做封面」。只想加密时，点「保存标准加密文件」，下载的文件名为 Velune.velune。已有的 .apate 文件请选「打开文件」，无需改名或重新加密。「旧版文件」用于还原 Apate 1.0 的无密码伪装文件。恢复密钥请单独保管。用网盘或聊天软件传文件时，务必选择原件传输。

[查看格式和容量说明](../RELEASE-NOTES.zh-CN.md)

## Build and sample details

Run `npm run build:velune` here with Node, Cargo, the locked dependencies and the wasm32-unknown-unknown toolchain. The checked V1 reader and the opt-in web-create build are bundled into dist/velune-local/Velune.html. The app opens in desktop Chrome and Edge, including offline. The default reader has no writer imports.

Start with the travel album or drag local files into Create. The three public samples use the demonstration phrase `Velune Sunset`. Standard encrypted files and each ZIP are limited to 128 MiB including overhead. Covers are public. MP4 and MOV allow 128 MiB, other covers 32 MiB with 2 KiB reserved for MKV and PDF. The PDF template and MKV carry extractable encrypted attachments. The folder picker returns files only. Drag a directory to include empty subdirectories on supported browsers. ZIPs are unencrypted. Switching away locks the page and drops unsaved results. Send originals through cloud drives and chat apps.

The trip includes synthetic artwork, a bilingual journal, a short film and animated stars. The photo, film and PDF samples hold the same archive. The licensed Outfit font is accompanied by its OFL text.
