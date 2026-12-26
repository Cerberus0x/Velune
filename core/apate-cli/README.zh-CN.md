[English](README.md) · 简体中文

# Velune 命令行

想确认一份文件换台设备后还能打开，可以先用 `verify` 核对里面的内容，再用 `export` 取回原件。文件在本机处理。

已有的 .apate 文件可以直接打开，无需改名或重新加密。运行 `create` 或 `extract-velune` 时省略 `--out`，会在当前目录保存为 `Velune.velune`。遇到同名文件，请用 `--out` 另取文件名。原命令 `extract-apate` 仍可用。

## 从一张照片开始

在 macOS 或 Linux 的终端里，进入存有照片 `sunset.jpg` 和封面 `coast.jpg` 的文件夹。先运行第一行，按提示输入密码。输入时屏幕上不会显示。把恢复密钥单独记下来，之后逐行运行下面的命令。

```sh
velune create --out trip.velune --with-recovery-key sunset.jpg
velune wrap --input trip.velune --cover coast.jpg --out journey.jpg
velune verify journey.jpg
velune ls trip.velune
velune export --dry-run --out-dir restored trip.velune
velune export --out-dir restored trip.velune
```

前两步会生成标准加密文件 trip.velune 和用海岸照片做封面的 journey.jpg。接下来核对伪装文件、列出内容，预览导出时的文件名和冲突。最后一步会把照片存到新的 restored 文件夹。导出的文件没有加密，想留在本机请避开自动同步的目录。

- 忘记密码时，用 `velune verify --recovery-key-file key.txt trip.velune` 核对。key.txt 只放创建这份文件时记下的恢复密钥。新生成的密钥打不开已有文件。
- 想看文件类型和大小，用 `velune inspect trip.velune`。核对加密内容请用 `verify`，公开封面不在核对范围内。
- 用网盘或聊天软件传文件时，务必选择原件传输。传完再打开核对，并单独保留标准加密文件。
- `wrap` 支持 JPG、静态 PNG、GIF、MP4、MOV、MKV 和限定版式的 PDF。输出文件的后缀请与封面保持一致。Windows 候选只用于取回文件，使用凭据文件和新的本地目录。
- 动态或 HDR 照片可以在 `wrap` 后加上 `--jpeg-still`，只取 JPG 主画面，去掉附带的视频或增强图。照片里的拍摄信息仍可能公开，原图会保留。

## 给脚本和 AI 助手

用 `velune --help-zh` 查看中文速查，`velune --help` 查看全部选项，`velune --version` 查看版本。旧命令 `apate-cli` 仍可用。人读提示会随版本调整，脚本请用 `--json`，同时检查退出码、标准输出和标准错误。核对未通过时，结果也可能在标准输出中。密码文件和管道会保留末尾换行。导出前先预览，遇到重名请先确认保存位置。

交给助手时，可以复制下面这段话。

> 先告诉我本机 Velune 的版本和可用操作。只处理我选定的文件。请让我在本机终端输入密码，别把密码、恢复密钥或文件内容写进对话、命令行或日志。先核对文件，再预览要导出的内容。等我确认后，把文件导出到新的本地文件夹。保留原件，不要上传或覆盖文件。

[从源码构建](README.md#build) · [版本说明](../../RELEASE-NOTES.zh-CN.md)
