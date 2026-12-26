# Apate 离线取回 · 2.0.0-rc.1

> 本文记录历史只读工具。当前请使用 [Velune 网页版与离线版](VELUNE.md)，新建文件使用 .velune，已有 .apate 仍可打开。

候选文件格式为 0.1，尚未冻结。只用合成副本验证。保留原件、读器和恢复凭据，分开存放。此工具不依赖 Apate 账号或服务器。浏览器扩展、设备备份、下载记录及所选存储服务的同步不受应用控制。

## 新设备恢复

1. 带上完整副本和单文件 HTML，对照可信来源的 SHA256SUMS 核对工具。断网，在桌面浏览器直接打开 HTML。若系统只显示预览，请保存后用浏览器打开。
2. 旧版 Android 或 Windows 文件选择右上角 V1，每次只还原一层，重开中间文件后再确认下一层。V1 不提供加密保密性。也可以使用随附独立的 V1 读器。
3. Safe V2 选择独立 .apate 副本。保持原口令的大小写、空格与 Unicode 字符，或勾选恢复密钥并输入独立密钥。任一凭据均足以解锁，两者均丢失时没有服务端找回途径。
4. 解锁只代表目录已认证。选择文件或目录，核对路径映射，再生成未加密的 ZIP。工具会先完整验证，损坏时不生成结果。浏览器可能取消、重命名或阻止下载。保存后重开 ZIP，核对清单、目录、大小与摘要。离开页面会锁定，已经保存的文件仍然存在。
5. 处理结束后锁定并关闭标签页。不要把未加密导出物放进不希望同步的目录。收到读取失败、存储不足或不支持提示时，保留副本，换到合适的平台重试，切勿上传原文件排障。

## 限制和独立工具

Web 只读。每个 ZIP 连同目录最多 128 MiB，最多 50,000 项，加密目录最多 16 MiB。小于等于 16 MiB 的加密输入可在内存里读取，更大输入依赖浏览器的分段读取能力。WebKit 在本机测试中无法从本地 HTML 分段读取较大的副本。优先使用桌面 Chrome 或 CLI。浏览器没有可靠的下载完成回执，页面不会把发起下载当成保存成功。

macOS CLI 需要本机架构匹配。Windows x64 恢复候选仅支持导出到已有本地父目录下的全新目录，文件系统需支持硬链接。现有目标、重解析点、不支持的文件系统会导致拒绝。Windows 候选不提供创建、交互隐藏输入及 read-at 文件输出。使用受保护的本机凭据文件，文件仅包含 UTF-8 口令原始字节，没有额外换行。使用恢复密钥时将下方参数替换成 `--recovery-key-file` 和对应文件路径。

```sh
apate-cli verify --passphrase-file PASSFILE COPY.apate
apate-cli list --recursive --passphrase-file PASSFILE COPY.apate
apate-cli export --dry-run --out-dir NEW --passphrase-file PASSFILE COPY.apate
apate-cli export --out-dir NEW --passphrase-file PASSFILE COPY.apate
```

按项导出时在 export 命令中增加 `--item ID`，ID 来自 list。仅针对选定文件成功不能证明其余内容完好。若失败，保留原件并检查已完成项和残余临时文件。不要复用含有旧结果的目标目录。

## 复建

安装 wasm32-unknown-unknown 目标和锁文件所需 Rust 依赖后，使用 Node.js 运行 `npm run build:v2` 与 `npm test`。构建使用已核对摘要的 V1 产物。WASM 仅允许导入本地读取函数，代码和 V1 读器全部内嵌。无需安装运行时依赖。正式安全审计和原生 Windows、iOS 实测另行记录。
