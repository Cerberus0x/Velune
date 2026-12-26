# Apate Safe V2 独立测试向量清单（`0.1-candidate`，候选测试计划）

> [!CAUTION]
> **本目录是 P1-05（`G02`）候选测试计划，不是格式冻结。**
> `spec_version = "0.1-candidate"`、`frozen = false`；本清单仅批准作为 `P1-06`–`P1-09` 实现与跨端验证依据，不构成生产格式、正式魔数、正式 UUID、正式 ABI 或长期兼容承诺；正式冻结留归 `P1-10` 独立安全评审与架构负责人终验。

## 1. 定位与目录归属

- 本目录 `spec/safe-v2-vectors/` 是 P1-05 规范作者的**独立向量清单目录**，仅包含：
  - `manifest.json`：机器可读 Stage A 预期索引（revision 2，438,245 B，SHA-256 `606094c88f0f53cc29bc561703011143a681291d88322e51c3d9f28f53fc1b58`）。
  - `README.md`：本说明文件。
- 本清单**不修改** `spec/safe-v2-candidate/` 下任何规范文件，所有常量（魔数、版本、偏移公式、UUID、HKDF `info`、错误码 `0..=17`）严格以该目录为唯一来源。
- `manifest.json` 绑定的盘上规范文件实测 SHA-256（2026-12-23 05:47 修订版；`SPEC.md` / `INTERFACES.md` / `VECTOR-PLAN.md` 于 05:47 更新，`DECISIONS.md` 未变）：

| 规范文件 | 字节数 | 行数 | SHA-256 |
|---|---:|---:|---|
| `spec/safe-v2-candidate/SPEC.md` | 55,802 | 529 | `8ea3126f9f4528661c1cef5846b5ec02efbfc2c9b8ab33a4631db8a8b5c03c4b` |
| `spec/safe-v2-candidate/INTERFACES.md` | 36,677 | 275 | `a01b9496682e9a9a35867d3ad00561a0c6c29366c0b7487cc88411072fc5fc88` |
| `spec/safe-v2-candidate/VECTOR-PLAN.md` | 32,247 | 204 | `64c80cb654f1980e63164f115b574283345ab2b91deda056b330dd4dfcc98086` |
| `spec/safe-v2-candidate/DECISIONS.md` | 13,664 | 92 | `4ac6e4b36b30e0a719d897b469df154a5e54c1652150bc9b2003baeb63bd866b` |

## 2. Stage A 与 Stage B 分层契约

| 阶段 | 内容 | 本清单状态 |
|---|---|---|
| **Stage A（规范可推导结构预期）** | 输入构造规则、精确偏移/长度、分段数量、编码长度、预期状态与精确 `ApateErrorCode`、读次数与零泄漏断言 | **COMPLETE_P1_05**；`manifest.json` 的 `expected_layout` / `expected_result` / `inputs` 全部为 Stage A 数值 |
| **Stage B（实测二进制黄金向量）** | Argon2id/HKDF 输出、XChaCha20-Poly1305 密文与标签、完整 `.apate` / `.mp4` 黄金文件及其 SHA-256 | **PLANNED_FOR_P1_06**；每条向量 `status = "PLANNED_FOR_P1_06"`、`binary_sha256 = null`、`golden_artifacts = null` |

- **严禁伪造**：P1-05 阶段未生成任何密文、标签、Argon2id/HKDF 输出或黄金文件 SHA-256；`manifest.json` 中仅含规范文件实测 SHA-256、规范常量空文件 SHA-256（`e3b0c442…b855`）与规范测试输入模板 hex（`TEST_DEK_A`、`TEST_RECOVERY_KEY_A` 等），不含任何预计算密码学输出。
- `manifest.json` 顶层与每条向量均携带 `stage_b` 对象；Stage B 状态只能在 P1-06/P1-07 真实生成并经独立复跑核对后升级（如 `P1-06-GENERATED`）。

## 3. 7 组 / 49 条向量与关键变体

共 7 组 **49 条**确定性用例（另含 **24 个嵌套细分变体**），完整覆盖 `G02`、`S01`–`S04`、`D01`–`D02`、`M01`–`M02`、`X01`（并含 `W01`）与全部 **10 项**强制工程约束。

| 组别 | 向量编号范围 | 行数 | 验收项 | 组级约束 | 计划生成端 |
|---|---|---:|---|---|---|
| 密钥派生与凭据编码 | `TV-KDF-01`–`TV-KDF-04`（含 `03a/03b/03c`） | 6 | `G02`, `S01` | `P1-05-IO-01`, `P1-05-CANCEL-01` | P1-06（P1-08/P1-09 互验） |
| 解锁、双槽、改名与预算 | `TV-S01-01`–`TV-S01-03` | 3 | `S01`, `X01` | `P1-05-IO-01` | P1-06（P1-08/P1-09 互验） |
| 篡改、损坏、版本与禁回退 | `TV-S02-01`–`TV-S02-14`（含 `12a/12b`、`13a`–`13g`） | 14 | `S02` | `P1-05-IO-01` | P1-06（全端复跑） |
| 目录安全、空文件、冲突与导出 | `TV-S03-01`–`TV-S03-05`（含 `01b`、`05b/05c`） | 5 | `S03` | `P1-05-AEAD-01`, `P1-05-IO-01` | P1-06（P1-08/P1-09 互验） |
| 生命周期、取消、源变更与锁定 | `TV-S04-01`–`TV-S04-06` | 6 | `S04` | `P1-05-CANCEL-01`, `P1-05-IO-01`, `P1-05-JNI-01` | P1-06–P1-09 |
| 分段边界、>4 GiB、随机读与跨端 | `TV-D01-01`–`TV-D01-05`, `TV-D02-01` | 6 | `D01`, `D02` | `P1-05-32BIT-01`, `P1-05-WASM-01`, `P1-05-AEAD-01`, `P1-05-JNI-01/02`, `P1-08-ELF-16KB`, `P1-05-SCOPE-01` | P1-06, P1-08, P1-09 |
| MP4 `uuid` 外观与离线演练 | `TV-M01-01`–`TV-M01-07`, `TV-M02-01`, `TV-X01-01` | 9 | `M01`, `M02`, `X01` | `P1-05-MP4-01`, `P1-05-WASM-01`, `P1-05-SCOPE-01` | P1-07, P1-09, P1-10 |

### 关键变体与更新要点

- **`TV-D01-03`（>4 GiB 稀疏窗口，3 对象精确布局）**：1 槽 LowMemory，`header_total_len = 236`，`chunk_size = 65,536`，3 个 `FILE` 条目 `mime_len = 0`；`manifest_plain_len = 48 + 118 + 121 + 118 = 405 B`，`manifest_ciphertext_len = 445 B`，`payload_region_offset = 681`。
  - `id=1` `"sparse_pad.bin"`（14 B）：`plain_len = 4,293,914,199 B`（`65,520` 块 = `65,519×65,536 + 61,015`），`payload_encoded_len = 4,294,962,519 B`，占 `[681 .. 4,294,963,200)`；
  - `id=2` `"straddle_4gib.bin"`（17 B）：`payload_offset = 4,294,963,200`（`0xFFFFF000`），`plain_len = 8,192 B`（1 块），`payload_encoded_len = 8,208 B`，占 `[4,294,963,200 .. 4,294,971,408)`，真实跨越 `4 GiB = 4,294,967,296`（`0x1_0000_0000`）；
  - `id=3` `"after_4gib.bin"`（14 B）：`payload_offset = 4,294,971,408`，`plain_len = 4,096 B`（1 块），`payload_encoded_len = 4,112 B`，占 `[4,294,971,408 .. 4,294,975,520)`；
  - `payload_region_len = 4,294,974,839 B`，`archive_total_len = 4,294,975,520 B`，`chunk_count = 65,522`；严格无间隙无重叠。32 位地址回绕窗口（4 GiB 边界 `0x1_0000_0000 -> 0`，对象 B 偏移回绕至 `4,112`）必须失败返回 `AUTH_FAILED(3)`；`offset = u64::MAX - 8, len = 16` 返回 `OUT_OF_BOUNDS(4)`。
- **`TV-S02-13g`（反预分配 OOM）**：短目录仅含 48 B `ManifestHeader`，却声明 `entry_count = 1,000,000`；`manifest_plain_len = 48`，`manifest_ciphertext_len = 88`，`payload_region_offset = 324`，`archive_total_len = 324`，`chunk_count = 0`。分配前检查 `(manifest_plain_len - 48) >= entry_count × 104` 失败（`0 < 104,000,000`）→ `unlock` 返回 `CORRUPT(2)`，**0 次大额 `Vec` 预分配**（默认预算 `max_manifest_entries = 1,000,000` 未超出；若预算更小则按 SPEC §6.3 优先级先返 `RESOURCE_LIMIT(6)`）。
- **`TV-S03-05c`（缩略图预算）**：`FILE` id=1 为 `65,536 B` 照片，`THUMBNAIL` id=2 `plain_len = 2,097,152 B`（2 MiB，32 块，编码 `2,097,664 B`）；`manifest_plain_len = 275`，`manifest_ciphertext_len = 315`，`payload_region_offset = 551`，`payload_region_len = 2,163,216`，`archive_total_len = 2,163,767`，`chunk_count = 33`。在受限预算 `max_thumbnail_bytes = 1,048,576`（1 MiB）下：`unlock` 与 `export(id=1)` 均 `OK(0)`，仅 `read_at(id=2)` 返回 `RESOURCE_LIMIT(6)`。
- **`TV-M01-06f`（MP4 截断尾部盒）**：合法 32 位 Apate `uuid` 盒（`L_mp4 = 55,557 B` + 580 B = `56,137 B`）后紧跟截断的 5 字节尾部盒（`< 8 B` 盒头），总长 `56,142 B`；已命中 Apate UUID 后后续盒帧截断 → `CORRUPT(2)`，严禁回退 Legacy V1。
- **`TV-KDF-04`（恢复密钥解析前缀规则）**：规范编码为 `APV2-` + 14 组 × 4 字符 Crockford Base32（共 74 字符，24 位校验和）。解析清洗后**仅当长度为 60 且以 `"APV2"` 开头**才剥离 4 字符前缀；清洗后长度恰为 56（即使以 `"APV2"` 开头）**不得误截断**；新增 56 字符无前缀但以 `"APV2"` 开头的边界用例（Stage B 构造校验和合法夹具）；含 `U`、截短 1 字符或校验和失败均 `AUTH_FAILED(3)`。
- **`TV-D01-04`（WASM JS 包装层类型/边界）**：`-1n`、`2^64`（`18446744073709551616n`）在进入 WASM 前被拦截 → `OUT_OF_BOUNDS(4)`；普通 `Number`/`string` 等非 `BigInt` 类型 → `INVALID_ARGUMENT(17)`；JS `readAt` 回调抛错传播为 `IO(7)`。更新后的 `INTERFACES.md` §2.1 / §5 `P1-05-WASM-01` 已与 `VECTOR-PLAN.md` 完全对齐（初始盘上版本曾将 `Number` 列为 `OUT_OF_BOUNDS(4)`，现冲突已消除）。

## 4. P1-06–P1-09 消费方式

`manifest.json` 可直接被 P1-06 Rust/CLI、P1-07 MP4、P1-08 Android、P1-09 WASM 测试工程解析（`schema_version = 1`）：

1. **加载**：读取顶层 `spec_sources`、`spec_constants`、`error_codes`（完整 `0..=17`）、`layout_formulas`、`groups`、`verification_matrix`、`constraint_matrix` 与 `vectors[49]`；先校验 `spec_sources` 的 SHA-256 与本目录绑定值一致。
2. **构造与断言**：按每条向量 `inputs` 与 `expected_layout` 构造夹具（`slot_count`、`manifest_offset`、`manifest_ciphertext_len`、`payload_region_offset`、`payload_region_len`、`archive_total_len`、`chunk_count` 及条目/块偏移），按 `expected_result.error_code` / `error_name`、`outcomes[]` 与 `read_count_constraints` 断言；`variants[]` 覆盖 `12a/12b`、`13a`–`13g`、`01b`、`05b/05c`、`4a/4b`、`5a/5b/5c`、`6a`–`6f` 等细分用例。
3. **Stage B 生成与回填**：
   - **P1-06（`apate-core` / `apate-cli`）**：按 Stage A 夹具生成真实二进制黄金样本，补充真实 `argon2_raw_key`/`kek_pass`/`kek_rec`/`manifest_key`/`object_key`、密文与 Poly1305 标签、`header_sha256`、完整 `.apate` 文件及 SHA-256，写入 `golden_artifacts` 与 `binary_sha256`；经独立复跑核对后升级 `status`。
   - **P1-07（`apate-mp4`）**：生成 `TV-M01-*` / `TV-M02-01` 的 32 位 `size`、64 位 `largesize`、`fMP4`、重复/截断/`size==0` 盒、`ffmpeg` 重封装/重编码及云盘往返样本。
   - **P1-08（`apate-jni`）**：消费 P1-06 样本并回写 Android 创建样本；校验 256 块回调 `callback_count == 256`、密文缓冲按 `header.chunk_size + 16`（默认 `65,552 B`）预分配、0 头部重读、`PT_LOAD` 16 KiB 对齐、`zipalign -P 16 -c` 与 16 KiB 页模拟器实测；覆盖 `TV-S04-06` 句柄表并发安全。
   - **P1-09（`apate-wasm`）**：消费 P1-06/P1-08 样本，校验 `TV-D01-04` 包装层规则、`TV-X01-01` 离线 `initSync` 断网冷启 0 外部请求，以及 `TV-D02-01` 跨端交叉互读。
4. **跨端对齐**：CLI / Android / WASM 三端对同一 Stage B 样本逐项比对目录树、明文 SHA-256 与错误码；未实现端在报告中明确标 `NOT_RUN`，所有实测按真实设备/浏览器/页大小/尺寸分栏披露（`P1-05-SCOPE-01`）。

## 5. 独立验算与交叉核对结果

- **方法**：使用无落盘只读 Python 3 脚本，按 `SPEC.md` 公式对 `VECTOR-PLAN.md` §3 全部数值与 `manifest.json` 逐条独立复算；另执行严格 JSON 解析（含重复键检测）、布局方程、Stage B 空值、错误码与约束覆盖校验。
- **算术结果**：**99/99 项公式一致性检查全部通过，0 项字节长度/偏移/错误码算术偏差**；`manifest.json` 严格校验 **0 错误**（49 条唯一 ID、24 个唯一变体、7 组计数 6/3/14/5/6/6/9、全部布局方程自洽、无伪造密文/SHA-256、10 项约束与 11 个验收编号全覆盖）。
- **错误码覆盖**：完整嵌入 `0..=17` 表；49 条向量及变体实际触发 `0,1,2,3,4,5,6,7,11,12,13,14,15,16,17`；`STRUCTURE_ONLY_V1(8)`、`REAUTH_REQUIRED(9)`、`LOCAL_COPY_REQUIRED(10)` 已在规范定义但 `VECTOR-PLAN.md` 未安排专门用例（记录于 `independent_recomputation.cross_document_findings` `F-08`）。
- **盘上规范更新说明**：编制期间 `SPEC.md`、`INTERFACES.md`、`VECTOR-PLAN.md` 于 05:47 在盘上更新（`DECISIONS.md` 未变）；`manifest.json` revision 2 已按更新后原文重算并绑定新 SHA-256。初版盘上规范中的两处交叉冲突（`F-01`：`Number` 错误码；`F-02`：`TV-D01-03` 连续性与跨 4 GiB 冲突）均已由更新版规范解决，最终清单无残留偏差。
- **保留说明项（不阻断一致性）**：
  - `F-03`：`TV-M01-04b` 含 65,537 个 8 字节 `free` 盒，加必需 `ftyp` 后顶层盒总数为 65,538（仍超出默认预算 65,536）；
  - `F-04`：`verify_all` 项级失败按 `INTERFACES.md` §4.8 通过 `VerifyAllReport.status = Failed` + `first_failure.error_code` 报告，`VECTOR-PLAN.md` 表述为 `verify_all -> AUTH_FAILED(3)`，清单同时记录两者；
  - `F-05`：`TV-S04-05` 的 `WriteUnverified` 是随 `Ok(0)` 返回的 `verification_status`（状态码 11 / `WRITE_UNVERIFIED`），非 `Err`；
  - `F-06`：恢复密钥 32 B 密钥区内任意单字符篡改使 24 位校验和失败的概率为 `1 - 2^-24`，测试应固定一个已验证失败的变异；
  - `F-07`：`VECTOR-PLAN.md` 未固定部分夹具参数（槽数、名称、MIME 长度、明文长度/目录体字节）的向量，由 `manifest.json` 显式声明确定性夹具（`layout_source` 标 `DECLARED_FIXTURE_*`；顶层 15 条、变体 8 个，详见 `fixture_policy`），不构成规范修改，P1-06 可替换夹具但须保持 SPEC 公式与布局数值关系。

## 6. 明确未测项声明

- **所有密码学输出未测/未生成**：Argon2id 输出、HKDF 子密钥、XChaCha20-Poly1305 密文与标签、`header_sha256`、目录/数据块认证标签、完整 `.apate` / `.mp4` 黄金字节及其 SHA-256 均**尚未生成**，统一属 Stage B（`PLANNED_FOR_P1_06`；MP4 相关由 P1-07 生成）。
- **所有跨端运行实测未执行**：Native/Node/Chrome/Android 四端一致性、Android JNI 回调与 16 KiB 页模拟器、WASM 离线 `file://` 冷启与 Worker 回收、真实播放器与云盘往返、>4 GiB 稀疏运行、性能/内存/ART 堆观测等均属 `PLANNED_FOR_P1_06..P1_09`（冻结门槛见 `DECISIONS.md` §4）。
- 本清单**不构成**任何“已通过密码学验证”或“格式已冻结”的声明；Stage B 真实生成并由独立复核者重算比对前，不得对外宣称整包验证或生产可用。
