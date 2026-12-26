# Apate V1 离线还原器（`1.0.0-rc.1`）使用说明

> 工具标识：`apate-v1-restorer`  
> 工具版本：`1.0.0-rc.1`（开发候选版本，非正式发版）  
> 目标兼容格式：`Legacy V1`（Windows Apate v1.4.x / Android 1.0）  
> 交付文件：`apate-v1-restorer-offline-1.0.0-rc.1.html`

## 1. 安全边界与重要提示

- **Legacy V1 是文件伪装，不是密码学加密。** 无需口令即可按格式还原，也不包含可信的内建全文件原始摘要。
- **本地离线处理与云盘同步的区别：** 本 HTML 为单一自包含文件，零外链脚本、零外部字体、零分析遥测、零网络请求。所有读取与处理都在浏览器本地完成；但若您将下载后的明文文件保存到云盘同步目录（如 iCloud Drive、OneDrive、Google Drive、Dropbox 等），明文内容可能被存储服务独立同步。
- **仅另存、单次只剥一层、不自动打开：** 工具不会原地覆盖源文件，也不会自动连剥多层或自动打开输出文件。若文件是双层嵌套伪装，需在首次下载结束后手动重新选择新文件再执行一次。
- **不保存原始文件名：** Legacy V1 格式不在文件内部保存原始文件名：如果外层伪装文件曾被改名，还原后无法恢复原名；文件后缀仅用于生成建议输出名（去掉最后一个后缀，无后缀时追加 `.restored`），不参与格式判定或内容字节还原。
- **已停用所有浏览器直接文件/目录写入接口：**
  - `showSaveFilePicker()` 在覆盖确认阶段可能早于 `isSameEntry()` 返回前即预截断已有文件；
  - `showDirectoryPicker()` 的“先检查不存在、再创建文件”是非原子的，在并发任务下存在同名覆写与按名 `removeEntry()` 误删其他已完成文件的竞态风险；
  - 因此 `1.0.0-rc.1` 彻底停用并移除了 `showSaveFilePicker`、`showDirectoryPicker`、`getFileHandle`、`createWritable`、`removeEntry`，交付 HTML 中对这 5 个接口保持 **0 引用、0 调用**。
  - **唯一实际交付保存路径**为有界浏览器下载（`blob-download-bounded`，严格上限 `256 MiB`）。

## 2. 断网冷启动使用方法

1. 将 `apate-v1-restorer-offline-1.0.0-rc.1.html` 保存到本地磁盘。
2. 校验文件完整性和 SHA-256（见第 5 节）。
3. 建议断开网络连接，并使用全新浏览器配置或无痕窗口直接通过 `file://` 打开该 HTML 文件。
4. 拖入或选择待还原文件，查看只读预检结果：
   - `KNOWN_MASK`：头部命中 5 种内置面具之一（`ONE_KEY` / `JPG` / `MOV` / `MP4` / `EXE`）。仍无全文件原始摘要。
   - `STRUCTURE_ONLY`：仅满足末尾 4 字节长度方程，**可能是普通文件，存在误判风险且无原始摘要**。必须手动勾选二次确认框后才能解锁下载按钮。
5. 如需调整下载建议名，可在预检卡片中修改「建议下载文件名」（最终保存名由浏览器下载管理器决定）。
6. 点击「发起单层下载（仅还原一层）」；处理途中可随时点击「取消还原」。
7. 完成后请核对状态：
   - **已发起单层下载（`download_initiated`）**：仅表示已触发浏览器下载，请于浏览器下载记录中核对实际保存结果与最终文件名；页面展示的 SHA-256 仅对应本次生成的输出字节。
   - **取消与异常状态区分**：仅在用户主动取消或明确选择器取消时显示取消面板；无用户取消请求而发生的底层异常（包括意外 `AbortError`）一律按写入/处理失败展示。
   - **5 阶段残留提示**：一旦创建结果无法确认（`possible_leftover` 或 `cleanupVerified: false`），页面将明确告警并提示手动检查保存位置；写入流未打开时不会宣称“已中止写入流”。

## 3. 能力分级

| 维度 | 唯一交付路径（`blob-download-bounded`） | 浏览器直接写盘/目录流式写入 |
| --- | --- | --- |
| 保存方式 | 有界 Blob 下载（严格上限 `256 MiB`，超限直接拒绝报 `EXCEEDS_BLOB_FALLBACK_LIMIT`；拦截或异常报 `DOWNLOAD_BLOCKED`） | 已在 `1.0.0-rc.1` 停用（`no-atomic-exclusive-create`） |
| 覆盖与原件防护 | 由浏览器下载管理器生成独立副本，绝不覆写、截断或删除源文件或其他并发任务成品 | — |
| 执行引擎 | 内联 Blob Worker 后台分片执行；若 `file://` 策略阻止 Blob Worker，自动无损降级为主线程分片异步执行（保留进度条与取消能力） | — |

## 4. 受限平台与 CLI / Android 备选说明

- 当前版本所有浏览器均统一使用有界 Blob 下载，**最大允许预计输出 256 MiB**；超过该大小会在缓存前立即拒绝，不会尝试无限内存缓存。
- 若需处理大于 256 MiB 的 Legacy V1 文件，或所在浏览器/WebView 拦截 Blob 下载：请使用配套桌面端 CLI 或 Android 应用离线还原。
- 各浏览器/系统组合的真实测试状态请严格以同目录 `compatibility.json` 为准；标为 `NOT_RUN` 的平台尚未在当前 exact HTML 摘要上完成实测。

## 5. 完整性校验步骤

在 `dist/1.0.0-rc.1/` 目录执行：

- **macOS**：
  ```sh
  shasum -a 256 -c SHA256SUMS
  ```
- **Linux**：
  ```sh
  sha256sum -c SHA256SUMS
  ```
- **Windows (PowerShell)**：
  ```powershell
  Get-FileHash -Algorithm SHA256 .\apate-v1-restorer-offline-1.0.0-rc.1.html
  ```
  并与 `SHA256SUMS` / `manifest.json` 中的 `sha256` 值逐字符比对。

## 6. 交付清单

- `apate-v1-restorer-offline-1.0.0-rc.1.html`：单文件离线还原器
- `manifest.json`：工具标识、版本、文件大小、SHA-256 与格式边界元数据
- `SHA256SUMS`：本目录文件校验摘要
- `README-zh-CN.md` / `README-en.md`：中英双语说明
- `compatibility.json`：与当前 HTML 摘要绑定的实测与 `NOT_RUN` 兼容性矩阵
