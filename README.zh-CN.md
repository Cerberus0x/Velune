[English](README.md) · 简体中文

# Velune

把一次旅行装进一张照片。打开它，别人看到的是海边的日落。用 Velune 输入密码，你能看到月升、沿途的短片，还有那天的日记。

[下载安卓版](https://github.com/Cerberus0x/Velune/releases/download/velune-v1.0.0/Velune-1.0.0-arm64.apk) · [保存离线网页版](https://github.com/Cerberus0x/Velune/releases/download/velune-v1.0.0/Velune.html) · [命令行 · macOS ARM64](https://github.com/Cerberus0x/Velune/releases/download/velune-v1.0.0/Velune-1.0.0-macOS-arm64.zip)

[Velune 1.0 更新说明](RELEASE-NOTES.zh-CN.md)

## 从一张日落开始

- **先看示例**　在网页版打开「灯塔以西」，选照片、影片或文档。打开相册后，点「用示例练习加密」。
- **加密文件**　选择文件或文件夹，设置密码。恢复密钥也能打开文件，请单独保管。密码和密钥都遗失后，只能从原件重新开始。
- **伪装外观**　选用内置封面，或用自己的照片、影片或 PDF。所有人都能看到封面。只想加密时，保存为 .velune 文件。已有的 .apate 文件可以直接打开，无需改名或重新加密。
- **换台设备**　用网盘或聊天软件传文件时，务必选择原件传输。压缩或另存后，里面的内容可能打不开。建议另留一份已打开核对过的标准加密文件。

## 在哪里用

| 版本 | 能做什么 |
| --- | --- |
| [安卓版](android/VAULT.md) | 加密、伪装、打开、预览和导出。适用 Android 8.0 及以上的 64 位 ARM 设备 |
| [网页版和离线版](web-restorer/VELUNE.md) | 用浏览器加密和打开。离线版保存一次，断网时双击就能用 |
| [命令行](core/apate-cli/README.zh-CN.md) | 用 `velune` 加密、核对和导出。已有脚本可以继续使用 `apate-cli` |
| 旧版文件 | [Apate 1.0](https://github.com/Cerberus0x/Velune/releases/tag/v1.0) 伪装的文件在安卓版选「旧版 Apate 文件」还原，网页版选「旧版文件」。旧版没有加密，任何人都能还原。与 Windows Apate 1.4.x 的互通范围见[兼容记录](android/README.md) |

文件在本机处理。导出的文件和 ZIP 没有加密，网盘可能自动同步。想只留在设备上，请选不参与同步的文件夹。

可选封面有 JPG（含 JPEG）、PNG、GIF、MP4、MOV、MKV 和 PDF。部分文件需要换用内置封面，PDF 请用内置模板或同类文件。MKV 和 PDF 中的加密附件可以单独取出，打开仍需密码或恢复密钥。详见[版本说明](RELEASE-NOTES.zh-CN.md)。

## 开源与致谢

[安卓构建](android/README.md) · [网页构建](web-restorer/VELUNE.md) · [验证说明](verification/README.md)

Velune 的旧版文件兼容功能沿用 [rippod/apate](https://github.com/rippod/apate) 的文件格式与内置外观。项目按 [GPL-3.0-or-later](LICENSE) 开源，感谢原作者和开源社区。参见[组件与字体声明](android/NOTICE.md)。
