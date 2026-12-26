export const TOOL_ID = "apate-v1-restorer";
export const TOOL_VERSION = "1.0.0-rc.1";
export const FORMAT_COMPAT = "Legacy V1";
export const MAX_BLOB_FALLBACK_MIB = 256;

export const MESSAGES = {
  "zh-CN": {
    docTitle: "Apate V1 离线还原器",
    brandName: "APATE",
    brandSubtitle: "Legacy V1 离线还原器",
    compatTag: "兼容 Windows Apate v1.4.x / Android 1.0 · Legacy V1",
    versionLabel: "版本 {version}",
    langToggleLabel: "English",
    langToggleAria: "Switch interface language to English",
    offlinePill: "纯本地离线 · 零网络请求",

    bannerHeading: "重要安全边界与同步提示",
    bannerLine1:
      "Apate Legacy V1 是文件伪装格式（兼容 Windows Apate v1.4.x / Android 1.0），不是密码学加密，无需口令即可按格式还原，也没有内建全文件原始摘要。",
    bannerLine2:
      "本工具完全在浏览器本地离线处理，不会上传文件。但若您将还原后的文件保存到云盘同步目录（如 iCloud Drive、OneDrive、Google Drive、Dropbox 等），明文内容可能被该存储服务独立同步。",

    step1Title: "1. 选择要还原的伪装文件",
    step1Hint: "仅读取文件尾 4 字节及必要头部（命中内置面具长度时）进行只读预检，不会修改原文件。",
    dropTitle: "拖入文件到这里，或点击选择",
    dropSub: "支持 Windows Apate v1.4.x / Android 1.0 生成的 Legacy V1 伪装文件",
    pickPrimary: "选择文件",
    pickFallback: "使用兼容文件选择",
    pickNoHandleNote:
      "当前版本（1.0.0-rc.1）已停用缺乏原子独占创建保证的浏览器直接文件/目录写入接口，统一采用有界本地浏览器下载（上限 {limit} MiB，由浏览器管理独立下载名，绝不覆写、截断或删除原件或其他任务成品）。超过 {limit} MiB 请改用桌面 CLI 或 Android 工具离线还原。",

    envTitle: "当前运行能力",
    envSaveModeLabel: "保存模式",
    envSaveModeBlob: "有界浏览器下载（上限 {limit} MiB）",
    envEngineLabel: "执行引擎",
    envEnginePending: "待检测（优先 Blob Worker，受限时自动降级主线程分片）",
    envEngineWorker: "后台 Blob Worker（主线程保持响应）",
    envEngineMain: "主线程分片异步（{reason}）",
    envEngineFallbackReasonBlocked: "file:// 或浏览器策略禁止 Blob Worker，已无损降级",
    envEngineFallbackReasonUnavailable: "浏览器不支持 Worker 或 Blob URL，已无损降级",
    envEngineFallbackReasonRuntime: "Worker 初始化失败，已自动降级",
    envSourceGuardLabel: "原件覆盖防护",
    envSourceGuardManual: "已启用（仅由浏览器下载管理器生成独立副本，停用直接写盘/删除，不覆写或截断源文件）",

    inspectingTitle: "正在进行有界只读预检…",
    inspectingSub: "正在读取尾 4 字节并在必要时校验内置面具特征，不会修改原件。",

    inspectTitle: "2. 预检结果与安全确认",
    selectedFileLabel: "选中文件",
    originalSizeLabel: "源文件大小",
    maskLengthLabel: "面具长度 (M)",
    outputSizeLabel: "预计单层输出 (N)",
    savedHeadLabel: "倒序保存头 (H)",
    tailStartLabel: "头保存起点 (T)",
    suggestedNameLabel: "建议输出文件名",
    outputNameInputLabel: "建议下载文件名（可修改；最终保存名由浏览器下载管理器决定）",
    suggestedNameNote:
      "Legacy V1 格式不在文件内部保存原始文件名：如果外层伪装文件曾被改名，还原后无法恢复原名；文件后缀仅用于生成建议输出名（去掉最后一个后缀，无后缀时追加 .restored），不参与格式判定或内容字节还原。",
    recognizedMaskLabel: "匹配面具",
    saveModeRowLabel: "本次保存方式",
    singleLayerNotice: "单次操作严格只剥离一层伪装；如需还原多层嵌套文件，请在上一步结束后重新选择中间层文件再操作。",

    confidenceKnownTitle: "已匹配内置面具（KNOWN_MASK）",
    confidenceKnownBody:
      "文件头与内置面具「{mask}」一致（长度 {maskLen}）。注意：Legacy V1 仍无内建全文件原始摘要，无法保证后续负载字节未被其他软件改动。",
    confidenceStructureTitle: "红色警示：仅结构匹配（STRUCTURE_ONLY）",
    confidenceStructureBody:
      "此文件仅满足 Legacy V1 末尾长度方程，未匹配任何内置面具特征。它很可能是普通文件，存在误判风险，且没有原始摘要可用于验证真实性。请确认来源可信，并务必另存为新文件后自行核对。",
    structureAckLabel:
      "我已了解此文件仅匹配结构特征，可能是普通文件；存在误判风险且无原始摘要。我将仅另存为新文件并自行核对，不覆盖原件。",

    maskNames: {
      ONE_KEY: "一键面具（ONE_KEY · MP4）",
      JPG: "JPG 图片头（JPG）",
      MOV: "MOV 视频头（MOV）",
      MP4: "MP4 视频头（MP4）",
      EXE: "EXE 可执行头（EXE）",
    },
    maskNone: "未匹配内置面具（自定义或普通文件）",

    blobLimitWarningTitle: "超出有界浏览器下载上限",
    blobLimitWarningBody:
      "当前版本已停用不具原子独占创建保证的浏览器直接文件/目录写入接口，统一采用有界 Blob 下载（上限 {limit} MiB）。预计输出大小 {size} 已超出上限，已拒绝处理以避免内存耗尽。请改用桌面 CLI 或 Android 工具离线还原。",

    saveActionDownloadLabel: "发起单层下载（仅还原一层）",
    saveActionNeedConfirm: "请先勾选上方 STRUCTURE_ONLY 风险确认",
    saveActionExceedsLimit: "超出 {limit} MiB 下载上限",
    saveActionDownloadHint:
      "将发起有界浏览器单层下载（上限 256 MiB，由浏览器生成独立下载件，绝不覆写、截断或删除原件）；源文件保持只读，未自动打开输出文件。",

    chooseAnotherBtn: "重新选择文件",
    retryBtn: "返回检查并重试",

    savingTitle: "正在准备单层下载…",
    savingPhaseHead: "正在倒序还原头部字节…",
    savingPhaseBody: "正在顺序复制剩余负载…",
    savingPhaseFinal: "正在计算输出 SHA-256 并发起浏览器下载…",
    savingPhasePrepare: "正在准备单层输出与校验参数…",
    savingBytes: "{written} / {total}",
    cancelBtn: "取消还原",
    cancellingBtn: "正在取消…",

    cancelledTitle: "已取消还原",
    cancelledBodyPicker: "你在选择保存位置时取消，未创建新目标文件，源文件未受影响。",
    cancelledBodyBlob: "操作已由用户中止，已丢弃内存中的临时分块，未发起下载，源文件未受影响。",
    cancelledBodyCreatedAndRemoved:
      "新建目标文件后操作中断/取消，已中止写入流并确认删除新建的空/不完整目标文件，源文件未受影响。",
    cancelledBodyCreatedAndRemovedNoStream:
      "新建目标文件后操作中断/取消；未打开写入流，已删除新建目标文件，源文件未受影响。",
    cancelledBodyCreatedAndRemovedUnknownStream:
      "新建目标文件后操作中断/取消，已确认删除新建目标文件，源文件未受影响。",
    cancelledBodyPossibleLeftover:
      "操作已中止，源文件未被写入；但目标文件可能已被创建，且无法确认已清理（可能遗留 0 B 或不完整文件），请手动检查保存位置。",

    successDownloadTitle: "已发起单层下载",
    successDownloadSubtitle:
      "已发起单层下载，实际保存结果请在浏览器下载记录中核对；摘要仅对应本次生成的输出字节，源文件未被修改，未自动打开输出文件。",
    successDirectoryLabel: "输出目录",
    successOutputNameLabel: "输出文件名",
    successOutputNameBrowserManaged: "{name}（最终保存名以浏览器下载管理器为准）",
    successOutputBytesLabel: "实际输出大小",
    successShaLabel: "输出文件 SHA-256",
    successCopySha: "复制摘要",
    successCopiedSha: "已复制",
    successCopyFail: "复制失败，请手动选中",
    successSaveModeLabel: "保存方式",
    successDownloadShaCaveat:
      "说明：此 SHA-256 仅对应本次生成并尝试发起下载的输出字节；浏览器可能拦截、取消或重命名下载，请以实际保存文件核对结果为准。Legacy V1 不包含可信的全文件原始摘要。",
    successNextLayerHint:
      "若该文件还有内层伪装（例如双层嵌套），本工具绝不会自动连剥两层。请点击“选择其他文件还原”主动选择刚才保存的新文件，再执行一次操作。",
    successPickNextBtn: "选择其他文件还原",
    successReinspectBtn: "查看刚才源文件信息",

    errorTitle: "无法作为 Legacy V1 还原",
    errorReadTitle: "读取或预检所选文件失败（READ_ERROR）",
    errorGetFileTitle: "获取所选文件失败（READ_ERROR）",
    errorGetFileBody:
      "文件选择器已返回文件句柄，但获取所选文件失败（READ_ERROR）。已清除先前加载的文件状态，请确认文件权限及存储状态后重新选择文件。",
    errorTargetAlreadyExistsTitle: "保存位置已存在同名目标（TARGET_ALREADY_EXISTS）",
    errorTargetAlreadyExistsBody:
      "目标位置已存在同名条目「{name}」，已拒绝覆盖且未截断任何已有文件。请更换其他位置或返回修改建议文件名后重试。",
    errorTargetCheckFailedTitle: "无法校验目标是否存在（TARGET_CHECK_FAILED）",
    errorTargetCheckFailedBody:
      "无法确认目标位置是否已存在「{name}」（{detail}）。为防止覆盖已有文件，已拒绝新建目标。",
    errorInvalidTargetNameTitle: "输出文件名不合法（INVALID_TARGET_NAME）",
    errorInvalidTargetNameBody:
      "输出文件名「{name}」不合法：不能为空、`.`、`..`，不得包含 `/`、`\\` 或控制字符。请返回修改文件名后重试。",
    errorSameSourceTitle: "检测到同源目标嫌疑，已拒绝写入（SAME_SOURCE_TARGET）",
    errorSameSourceBody:
      "目标句柄与源文件匹配，已立即拒绝写入。为防止误删原件，工具未对目标执行删除操作；请务必更换其他保存位置与文件名。",
    errorSameSourceUnverifiableTitle: "无法核实是否同源，已拒绝写入（SAME_SOURCE_UNVERIFIABLE）",
    errorSameSourceUnverifiableBody:
      "无法可靠验证目标与源文件是否不同（缺少 isSameEntry 比较能力、调用异常或返回值非布尔）。工具已拒绝写入。",
    errorDownloadBlockedTitle: "浏览器下载被拦截或失败（DOWNLOAD_BLOCKED）",
    errorDownloadBlockedBody:
      "已生成单层输出字节，但浏览器未能发起下载（可能被拦截策略阻止或发生异常）。请检查浏览器下载权限，或改用桌面 CLI / Android 工具离线还原。",
    errorLimitTitle: "文件超过有界下载上限（EXCEEDS_BLOB_FALLBACK_LIMIT）",
    errorLimitBody:
      "当前版本已停用浏览器直接文件/目录写入接口，预计输出 {size} 超过了 {limit} MiB 的有界浏览器下载上限。请改用桌面 CLI 或 Android 工具离线还原。",
    errorGenericTitle: "还原过程中发生错误",
    errorGenericBody: "操作未能完成：{detail}",
    errorInspectFallback: "文件不符合 Legacy V1 格式要求，或读取过程出错。",

    errorStateNotCreatedNote: "目标状态：未创建新目标文件（targetState: not_created），源文件未受影响。",
    errorStateCreatedAndRemovedNote:
      "新建目标文件后操作中断，已中止写入流并确认删除新建的空/不完整目标文件（targetState: created_and_removed），源文件未受影响。",
    errorStateCreatedAndRemovedNoStreamNote:
      "新建目标文件后操作中断；未打开写入流，已删除新建目标文件（targetState: created_and_removed），源文件未受影响。",
    errorStateCreatedAndRemovedUnknownStreamNote:
      "新建目标文件后操作中断，已确认删除新建目标文件（targetState: created_and_removed），源文件未受影响。",
    errorStatePossibleLeftoverTitle: "目标文件可能已残留，无法确认已清理（possible_leftover）",
    errorStatePossibleLeftoverBody:
      "目标文件可能已被创建，且无法确认已清理（可能遗留 0 B 或不完整文件），请手动检查保存位置。",
    errorStatePossibleLeftoverNote:
      "请手动检查保存位置中的同名文件「{name}」，如有 0 B 或不完整残留请自行处理。源文件未被写入。",
    cleanupErrorDetailLine: "详情：{detail}",

    errorCodes: {
      FILE_TOO_SHORT: "文件小于 5 字节，缺少 Legacy V1 末尾 4 字节长度字段。",
      TOO_SHORT: "文件小于 5 字节，缺少 Legacy V1 末尾 4 字节长度字段。",
      INVALID_TRAILER: "末尾 4 字节无法解析为合法的 Legacy V1 长度字段。",
      INVALID_MASK_LENGTH: "尾标记录的面具长度超出允许范围（必须满足 1 <= M < 306,783,378 字节）。",
      MASK_LENGTH_OUT_OF_RANGE: "尾标记录的面具长度超出允许范围（必须满足 1 <= M < 306,783,378 字节）。",
      NEGATIVE_ORIGINAL_LENGTH: "文件总长度不足以容纳尾标声称的面具长度（N = L - M - 4 < 0）。",
      INVALID_LAYOUT: "文件长度与面具长度不满足 Legacy V1 布局方程（T + H + 4 !== L）。",
      SHORT_READ: "读取文件范围时返回字节数不足，文件可能已变更或被截断。",
      READ_ERROR: "读取或预检所选文件失败，请确认文件权限及存储状态后重试。",
      OUT_OF_BOUNDS: "请求的读取偏移超出文件边界。",
      UNSUPPORTED_SOURCE: "当前浏览器无法按范围读取所选对象。",
      UNSAFE_OFFSET: "文件偏移超出 JavaScript 安全整数处理范围。",
      TARGET_ALREADY_EXISTS: "保存位置已存在同名文件或目录，已拒绝覆盖且未截断任何已有文件。",
      TARGET_CHECK_FAILED: "无法确认保存位置是否已存在同名文件，已拒绝新建。",
      INVALID_TARGET_NAME: "输出文件名不合法（不能为空、`.`、`..`，不得包含 `/`、`\\` 或控制字符）。",
      SAME_SOURCE_TARGET: "检测到目标与源文件匹配，已拒绝写入。",
      SAME_SOURCE_UNVERIFIABLE: "无法可靠验证目标与源文件是否不同，已拒绝写入。",
      DOWNLOAD_BLOCKED: "浏览器未能发起下载（可能被拦截策略阻止或发生异常）。",
      WRITE_ERROR: "处理、写入或完成输出文件时发生错误。",
      EXCEEDS_BLOB_FALLBACK_LIMIT: "预计输出超出 256 MiB 有界浏览器下载上限。",
      ABORTED: "操作已由用户取消。",
      WORKER_ERROR: "后台线程异常，可重试或使用主线程分片模式。",
    },

    footerNote:
      "独立离线工具：{toolId} v{version} · 目标格式：{format} · 单文件零外链 · 无分析遥测 · 无云端上传",
    footerCliNote:
      "当前版本统一使用有界浏览器下载（上限 256 MiB）；超出上限或受限平台请使用配套桌面 CLI 或 Android 工具离线还原。",
    unitExact: "（{count} 字节）",
    bytesExactOnly: "{count} 字节",
  },

  en: {
    docTitle: "Apate V1 Offline Restorer",
    brandName: "APATE",
    brandSubtitle: "Legacy V1 Offline Restorer",
    compatTag: "Compatible with Windows Apate v1.4.x / Android 1.0 · Legacy V1",
    versionLabel: "Version {version}",
    langToggleLabel: "中文",
    langToggleAria: "将界面语言切换为简体中文",
    offlinePill: "Local & Offline · Zero Network",

    bannerHeading: "Important Security Boundary & Sync Notice",
    bannerLine1:
      "Apate Legacy V1 is file disguise (compatible with Windows Apate v1.4.x / Android 1.0), NOT cryptographic encryption. No password is required, and there is no built-in full-file original digest.",
    bannerLine2:
      "All processing runs locally and offline inside your browser with zero uploads. However, if you save the restored output into a cloud-synced folder (such as iCloud Drive, OneDrive, Google Drive, or Dropbox), the plaintext file may be independently synced by that storage service.",

    step1Title: "1. Choose a disguised file",
    step1Hint:
      "Only the 4-byte trailer and (when matching a built-in mask length) the mask header are read for inspection. The source file is never modified.",
    dropTitle: "Drop a file here, or click to browse",
    dropSub: "Accepts Legacy V1 files produced by Windows Apate v1.4.x / Android 1.0",
    pickPrimary: "Choose File",
    pickFallback: "Standard File Picker",
    pickNoHandleNote:
      "Version 1.0.0-rc.1 disables direct browser file/folder write APIs because they lack atomic exclusive-create guarantees. All saves use bounded local browser downloads (max {limit} MiB; browser-managed independent filename; never overwrites, truncates, or deletes the source or other outputs). For files over {limit} MiB, use a desktop CLI or Android tool.",

    envTitle: "Runtime Capabilities",
    envSaveModeLabel: "Save mode",
    envSaveModeBlob: "Bounded Browser Download (max {limit} MiB)",
    envEngineLabel: "Engine",
    envEnginePending: "Auto (prefers Blob Worker, falls back to chunked main thread)",
    envEngineWorker: "Inline Blob Worker (keeps UI responsive)",
    envEngineMain: "Chunked Main Thread ({reason})",
    envEngineFallbackReasonBlocked: "Blob Worker blocked by file:// or browser policy",
    envEngineFallbackReasonUnavailable: "Worker or Blob URL unavailable in this browser",
    envEngineFallbackReasonRuntime: "Worker failed to initialize; switched safely",
    envSourceGuardLabel: "Overwrite guard",
    envSourceGuardManual: "Enabled (browser-managed download copy only; direct filesystem write/delete disabled; never overwrites or truncates source)",

    inspectingTitle: "Running bounded read-only inspection…",
    inspectingSub: "Checking the 4-byte trailer and built-in mask signature if applicable. Source remains untouched.",

    inspectTitle: "2. Inspection & Safety Confirmation",
    selectedFileLabel: "Selected file",
    originalSizeLabel: "Source file size",
    maskLengthLabel: "Mask length (M)",
    outputSizeLabel: "Est. 1-layer output (N)",
    savedHeadLabel: "Saved reversed head (H)",
    tailStartLabel: "Tail start (T)",
    suggestedNameLabel: "Suggested output name",
    outputNameInputLabel: "Suggested download filename (editable; final saved name is managed by the browser)",
    suggestedNameNote:
      "Legacy V1 does not store the original filename inside the file: if the disguised file was renamed, the original name cannot be recovered; the file extension is only used to suggest an output name (stripping the last suffix or appending .restored) and never affects format detection or byte restoration.",
    recognizedMaskLabel: "Matched mask",
    saveModeRowLabel: "Save method",
    singleLayerNotice:
      "Each run strictly removes one layer only. For nested files, select the saved intermediate file manually and run again.",

    confidenceKnownTitle: "Built-in mask matched (KNOWN_MASK)",
    confidenceKnownBody:
      "The file header matches built-in mask \"{mask}\" ({maskLen}). Note: Legacy V1 still has no built-in full-file original digest and cannot prove payload integrity.",
    confidenceStructureTitle: "Warning: Structure-only match (STRUCTURE_ONLY)",
    confidenceStructureBody:
      "This file only satisfies the Legacy V1 trailer length equation and does not match any built-in mask signature. It may be an ordinary file. False-positive risk exists and there is no original digest. Verify the source and save to a new file before inspecting.",
    structureAckLabel:
      "I understand this file only matches structural lengths, may be an ordinary file, carries false-positive risk, and has no original digest. I will save to a new file and verify it myself.",

    maskNames: {
      ONE_KEY: "One-Key Mask (ONE_KEY · MP4)",
      JPG: "JPG Header (JPG)",
      MOV: "MOV Header (MOV)",
      MP4: "MP4 Header (MP4)",
      EXE: "EXE Header (EXE)",
    },
    maskNone: "No built-in mask matched (custom mask or ordinary file)",

    blobLimitWarningTitle: "Exceeds bounded browser download limit",
    blobLimitWarningBody:
      "Direct browser file/folder write APIs are disabled in this version due to missing atomic exclusive-create guarantees. Bounded Blob download is capped at {limit} MiB. Estimated output ({size}) exceeds this cap, so processing is refused to avoid exhausting memory. Use a desktop CLI or Android tool for offline restoration.",

    saveActionDownloadLabel: "Download 1 Layer (Browser-managed)",
    saveActionNeedConfirm: "Confirm the STRUCTURE_ONLY warning above first",
    saveActionExceedsLimit: "Exceeds {limit} MiB download cap",
    saveActionDownloadHint:
      "Initiates a bounded browser download for one layer (max 256 MiB; independent browser-managed copy, never overwrites, truncates, or deletes the source). Source stays read-only and output is never auto-opened.",

    chooseAnotherBtn: "Choose Another File",
    retryBtn: "Back to Inspect & Retry",

    savingTitle: "Preparing single-layer download…",
    savingPhaseHead: "Restoring reversed header bytes…",
    savingPhaseBody: "Copying remaining payload chunks…",
    savingPhaseFinal: "Finalizing SHA-256 and initiating browser download…",
    savingPhasePrepare: "Preparing single-layer output…",
    savingBytes: "{written} / {total}",
    cancelBtn: "Cancel",
    cancellingBtn: "Cancelling…",

    cancelledTitle: "Restore cancelled",
    cancelledBodyPicker:
      "Cancelled in the save picker before any target file was created; source file untouched.",
    cancelledBodyBlob:
      "Operation cancelled by user and temporary in-memory chunks were discarded before downloading; source file untouched.",
    cancelledBodyCreatedAndRemoved:
      "The operation stopped after creating the new target file; the write stream was aborted and the newly created empty/partial file was confirmed removed. Source file untouched.",
    cancelledBodyCreatedAndRemovedNoStream:
      "The operation stopped after creating the new target file; no write stream was opened, and the newly created target file was removed. Source file untouched.",
    cancelledBodyCreatedAndRemovedUnknownStream:
      "The operation stopped after creating the new target file; the newly created target file was confirmed removed. Source file untouched.",
    cancelledBodyPossibleLeftover:
      "Operation stopped and the source file was not overwritten; however, a target file may have been created and removal could not be confirmed (a 0 B or incomplete file may remain). Please inspect the save location manually.",

    successDownloadTitle: "Single-layer download initiated",
    successDownloadSubtitle:
      "Single-layer download initiated — verify the saved file in your browser downloads; the SHA-256 covers only the generated output bytes, the source file was not modified, and output was not opened automatically.",
    successDirectoryLabel: "Output folder",
    successOutputNameLabel: "Output filename",
    successOutputNameBrowserManaged: "{name} (final name controlled by browser)",
    successOutputBytesLabel: "Actual output size",
    successShaLabel: "Output SHA-256",
    successCopySha: "Copy SHA-256",
    successCopiedSha: "Copied",
    successCopyFail: "Copy failed — select manually",
    successSaveModeLabel: "Save mode",
    successDownloadShaCaveat:
      "Note: this SHA-256 covers only the output bytes generated for this download attempt; the browser may block, cancel, or rename the download, so verify the actual saved file. Legacy V1 has no trusted full-file original digest.",
    successNextLayerHint:
      "If the file has multiple disguised layers (nested), this tool never strips two layers automatically. Click \"Choose Another File\" and explicitly select the new file you just saved.",
    successPickNextBtn: "Choose Another File",
    successReinspectBtn: "View Source Info",

    errorTitle: "Not a valid Legacy V1 file",
    errorReadTitle: "Failed to read or inspect selected file (READ_ERROR)",
    errorGetFileTitle: "Failed to retrieve selected file (READ_ERROR)",
    errorGetFileBody:
      "The file picker returned a file handle, but retrieving the selected file failed (READ_ERROR). Any previously loaded file state has been cleared; check file permissions and storage state and choose a file again.",
    errorTargetAlreadyExistsTitle: "Target already exists (TARGET_ALREADY_EXISTS)",
    errorTargetAlreadyExistsBody:
      "An entry named \"{name}\" already exists at the save location. Overwriting was refused and no existing file was truncated. Choose another location or change the suggested filename below.",
    errorTargetCheckFailedTitle: "Cannot check target existence (TARGET_CHECK_FAILED)",
    errorTargetCheckFailedBody:
      "Could not verify whether \"{name}\" already exists at the save location ({detail}). Creation was refused to prevent overwriting.",
    errorInvalidTargetNameTitle: "Invalid output filename (INVALID_TARGET_NAME)",
    errorInvalidTargetNameBody:
      "Output filename \"{name}\" is invalid (must not be empty, `.`, `..`, or contain `/`, `\\`, or control characters). Edit the filename and retry.",
    errorSameSourceTitle: "Same-source entry detected (SAME_SOURCE_TARGET)",
    errorSameSourceBody:
      "The target handle matched the source entry. Writing was refused and deletion was deliberately skipped to avoid deleting the source file. Choose a different location and filename.",
    errorSameSourceUnverifiableTitle: "Cannot verify same-source safety (SAME_SOURCE_UNVERIFIABLE)",
    errorSameSourceUnverifiableBody:
      "Could not reliably verify that the target differs from the source file (missing isSameEntry, exception, or non-boolean result). Writing was refused.",
    errorDownloadBlockedTitle: "Browser download blocked or failed (DOWNLOAD_BLOCKED)",
    errorDownloadBlockedBody:
      "Single-layer output bytes were generated, but the browser could not initiate the download (blocked by policy or threw an error). Check download permissions or use a desktop CLI / Android tool.",
    errorLimitTitle: "Exceeds bounded download cap (EXCEEDS_BLOB_FALLBACK_LIMIT)",
    errorLimitBody:
      "Direct browser file/folder write APIs are disabled in this version and the estimated output ({size}) exceeds the {limit} MiB bounded browser download cap. Use a desktop CLI or Android tool for offline restoration.",
    errorGenericTitle: "Restore failed",
    errorGenericBody: "The operation could not complete: {detail}",
    errorInspectFallback: "The file does not match Legacy V1 requirements or could not be read.",

    errorStateNotCreatedNote: "Target state: not created (targetState: not_created); source file untouched.",
    errorStateCreatedAndRemovedNote:
      "The operation failed after creating the new target file; the write stream was aborted and the newly created empty/partial file was confirmed removed (targetState: created_and_removed). Source file untouched.",
    errorStateCreatedAndRemovedNoStreamNote:
      "The operation failed after creating the new target file; no write stream was opened, and the newly created target file was removed (targetState: created_and_removed). Source file untouched.",
    errorStateCreatedAndRemovedUnknownStreamNote:
      "The operation failed after creating the new target file; the newly created target file was confirmed removed (targetState: created_and_removed). Source file untouched.",
    errorStatePossibleLeftoverTitle: "Target file may remain — removal unconfirmed (possible_leftover)",
    errorStatePossibleLeftoverBody:
      "A target file may have been created and removal could not be confirmed (a 0 B or incomplete file may remain). Please inspect the save location manually.",
    errorStatePossibleLeftoverNote:
      "Manually check the save location for \"{name}\" (a 0 B or incomplete file may remain). The source file was not overwritten.",
    cleanupErrorDetailLine: "Details: {detail}",

    errorCodes: {
      FILE_TOO_SHORT: "File is shorter than 5 bytes and lacks the 4-byte Legacy V1 trailer.",
      TOO_SHORT: "File is shorter than 5 bytes and lacks the 4-byte Legacy V1 trailer.",
      INVALID_TRAILER: "The trailing 4 bytes could not be parsed as a valid Legacy V1 length.",
      INVALID_MASK_LENGTH: "Trailer mask length is out of bounds (must satisfy 1 <= M < 306,783,378 bytes).",
      MASK_LENGTH_OUT_OF_RANGE: "Trailer mask length is out of bounds (must satisfy 1 <= M < 306,783,378 bytes).",
      NEGATIVE_ORIGINAL_LENGTH: "File size is smaller than trailer mask length plus 4 bytes (N = L - M - 4 < 0).",
      INVALID_LAYOUT: "File lengths do not satisfy the Legacy V1 equation (T + H + 4 !== L).",
      SHORT_READ: "Range read returned fewer bytes than requested. The file may have changed.",
      READ_ERROR: "Failed to read or inspect the selected file. Check file permissions and storage state and try again.",
      OUT_OF_BOUNDS: "Requested read offset is outside file bounds.",
      UNSUPPORTED_SOURCE: "The selected object cannot be read by byte range in this browser.",
      UNSAFE_OFFSET: "File offset exceeds JavaScript safe integer precision.",
      TARGET_ALREADY_EXISTS: "A file or folder with the same name already exists at the save location. Overwriting was refused and no existing file was truncated.",
      TARGET_CHECK_FAILED: "Could not verify whether the target name already exists at the save location.",
      INVALID_TARGET_NAME: "Invalid output filename (must not be empty, `.`, `..`, or contain `/`, `\\`, or control characters).",
      SAME_SOURCE_TARGET: "The target matched the source entry; writing was refused.",
      SAME_SOURCE_UNVERIFIABLE: "Could not reliably verify that target differs from source; writing was refused.",
      DOWNLOAD_BLOCKED: "The browser could not initiate the download (blocked by policy or threw an error).",
      WRITE_ERROR: "An error occurred while preparing, writing, or finalizing the output file.",
      EXCEEDS_BLOB_FALLBACK_LIMIT: "Estimated output exceeds the 256 MiB bounded browser download cap.",
      ABORTED: "Operation cancelled by user.",
      WORKER_ERROR: "Background worker error; retry or use chunked main-thread mode.",
    },

    footerNote:
      "Standalone offline tool: {toolId} v{version} · Target format: {format} · Zero external assets · Zero telemetry · Zero uploads",
    footerCliNote:
      "This version uses bounded browser downloads (max 256 MiB); for larger files or restricted platforms, use a companion desktop CLI or Android tool for offline restoration.",
    unitExact: "({count} bytes)",
    bytesExactOnly: "{count} bytes",
  },
};

export function normalizeLang(lang) {
  return lang === "en" ? "en" : "zh-CN";
}

export function t(lang, key, vars) {
  const dict = MESSAGES[normalizeLang(lang)] || MESSAGES["zh-CN"];
  const parts = key.split(".");
  let val = dict;
  for (const part of parts) {
    if (val && typeof val === "object" && Object.prototype.hasOwnProperty.call(val, part)) {
      val = val[part];
    } else {
      val = undefined;
      break;
    }
  }
  if (typeof val !== "string") return key;
  if (!vars) return val;
  return val.replace(/\{(\w+)\}/g, (_, k) =>
    Object.prototype.hasOwnProperty.call(vars, k) ? String(vars[k]) : `{${k}}`,
  );
}
