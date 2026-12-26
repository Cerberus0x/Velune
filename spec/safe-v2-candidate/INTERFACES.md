# Apate Safe V2 跨端核心与客户端接口契约（`0.1-candidate`）

> [!CAUTION]
> **候选接口契约 `0.1-candidate`，未冻结（NOT FROZEN）。**
> 本文件定义主仓 `core/` Rust workspace 与各平台客户端之间的统一语义、错误表、所有权与十项强制工程约束，供 `P1-06` 至 `P1-09` 实现与复核。正式 ABI、包版本号与对外兼容承诺留归 `P1-10` 终验后冻结。

---

## 1. Workspace 边界与模块所有权（`ADR-03`）

主仓唯一生产 Rust workspace 为 `core/`（`P1-05` 不创建工程，自 `P1-06` 起按工作包依次引入）：

```text
core/
├── Cargo.toml
├── Cargo.lock
├── apate-core/       # P1-06：Safe V2 格式、密码原语调用、认证目录、有界 I/O、会话管理（支持 no_std + alloc）
├── apate-cli/        # P1-06：独立离线恢复、创建与全量验证命令行工具
├── apate-mp4/        # P1-07：可选 MP4 顶层 uuid 适配层（仅向 apate-core 暴露 OffsetSliceReader）
├── apate-jni/        # P1-08：Android JNI 安全句柄与复用缓冲桥接（cdylib，强制 16 KiB 页对齐）
└── apate-wasm/       # P1-09：浏览器 WASM 绑定与 JS 包装层（离线 initSync、短命 Worker KDF）
```

### 1.1 硬边界规则
1. `apate-core` **严禁**依赖 JNI、WASM/JS、MP4 解析、网络、UI、账号系统或云厂商 SDK；内部不自行发明密码原语，统一封装已批准的成熟库（`chacha20poly1305`、`hkdf`、`sha2`、`argon2`、`zeroize`）。
2. 平台适配器负责文件选择、系统权限/SAF URI 授权、存储空间与原子提交策略、线程/Worker 调度和本地化 UI 文案；核心仅消费 `RandomReadAt`、`SequentialWriteSink`、`Budget` 与 `CancelToken` 抽象。
3. `experiments/p1-04-feasibility/` 实验代码严禁作为生产依赖引入；Android 既有 Legacy V1 Kotlin 路径（含 `operation/` 日志恢复）与 `P1-02` 独立 V1 Web 读器保持独立，不受本契约替换。

---

## 2. 统一错误分类枚举与脱敏诊断规则

跨 Rust、CLI、Android JNI 与 Web/WASM 统一使用以下稳定数值码（`u32`）与错误标识符。其中 `0..=7` 沿用 `P1-04` 已验证编码，`8..=17` 补齐 `docs/formats.md` 与 `ADR-05` 全部产品状态。

### 2.1 错误码总表（`ApateErrorCode`）

| 数值码 | Rust 枚举名 | 跨语言常量名 | 精确触发语义 |
|---:|---|---|---|
| `0` | *(成功)* | `OK` | 仅用于 FFI / JNI / CLI 退出码表示成功，不属于 `Err` 变体。 |
| `1` | `Unsupported` | `UNSUPPORTED` | 未识别格式；不支持的 `format_major`/`format_minor`、`manifest_version != 1`、`required_features` 未知必需位、未知 `cipher_suite_id`/KDF 算法或档位、未知 `slot_type`（`> 2`）/`entry.kind`（`> 3`）；能力保留位非零（专指 `PublicHeader.reserved_flags`、`slot_reserved`、`ManifestHeader.manifest_flags`、`ManifestEntry.entry_flags` bits `2..7`）；写入 MP4 时遇 `size == 0` 盒或不支持布局。 |
| `2` | `Corrupt` | `CORRUPT` | 截断或尾部附加字节（`archive_total_len != source.len()`）；`header_sha256` 不符；`slot_count == 0`、全零 `snapshot_id`/`salt`/`nonce`、非法 `chunk_size`、非法 `header_total_len`、KDF 参数与档位不符；重复 Apate UUID 或已命中 Apate UUID 的损坏载荷/截断盒帧；目录结构保留字段非零（专指 `ManifestHeader.reserved_0`、`ManifestEntry.entry_reserved`）、`HAS_MTIME/HAS_CAPTURE_TIME == 0` 但时间戳非零、目录二进制结构/反 OOM 边界错误、环路、越深（`> 64`）、非法路径字符/MIME、同级重名、数据区重叠或空洞；AEAD 通过但 `content_sha256` 不符。 |
| `3` | `AuthFailed` | `AUTH_FAILED` | **一切密码学 AEAD 认证标签验证失败**（口令槽解包失败、恢复密钥槽解包失败、目录信封 AEAD 失败、任意数据块 AEAD 失败）；口令为空（`unlock`）或恢复密钥格式/24 位校验和错误；向无恢复密钥槽的归档提交恢复密钥。 |
| `4` | `OutOfBounds` | `OUT_OF_BOUNDS` | `read_at` 的 `offset > object.plain_len` 或 `offset + len` 溢出；未知 `object_id`；JNI 传入负 `jlong` 偏移/长度；WASM JS 包装层传入 `BigInt` 但范围越出 `0n..=u64::MAX`。 |
| `5` | `Cancelled` | `CANCELLED` | `CancelToken` 在调用前或执行中被触发。预取消必须达成 **0 次底层读取、0 字节输出**。 |
| `6` | `ResourceLimit` | `RESOURCE_LIMIT` | 超出 `Budget` 任一项硬预算（`max_header_bytes`、`max_kdf_mem_kib`、`max_manifest_bytes`、`max_manifest_entries`、`max_chunk_size`、`max_dir_depth`、`max_thumbnail_bytes`、`max_mp4_top_level_boxes`、`max_single_read_at_bytes`、并发 KDF 数、口令 `> 4_096 B`）或宿主内存/磁盘空间不足。 |
| `7` | `Io` | `IO` | 底层文件描述符、SAF、OPFS/File 或临时存储的常规 I/O 错误（不含明确权限撤回或磁盘满）。 |
| `8` | `StructureOnlyV1` | `STRUCTURE_ONLY_V1` | 输入仅满足 Legacy V1 结构数学特征、未命中内置已知面具；客户端必须显式提示可能误判并要求用户确认后方可单层另存。 |
| `9` | `ReauthRequired` | `REAUTH_REQUIRED` | 平台存储授权失效或被用户撤回（如 Android SAF 持久权限丢失、浏览器 FileHandle 权限过期）。 |
| `10` | `LocalCopyRequired` | `LOCAL_COPY_REQUIRED` | 来源不支持随机定位（`!can_seek`），或目标存储需先暂存本地副本才可安全写入/回读。 |
| `11` | `WriteUnverified` | `WRITE_UNVERIFIED` | 数据已写出，但目标存储不支持独立重开与回读验证；客户端必须显式提示“已写出，尚未完整验证”，严禁引导删除原件。 |
| `12` | `SourceChanged` | `SOURCE_CHANGED` | 创建过程中检测到源文件长度、修改特征或两遍读取摘要发生变化；立即中止创建、清理未完成目标并列明受影响项。 |
| `13` | `NoApatePayload` | `NO_APATE_PAYLOAD` | 合法 MP4 容器中未发现任何匹配的 Apate Safe V2 `uuid` 盒（普通 MP4 或被转码/重封装剥离）。 |
| `14` | `SameSourceTarget` | `SAME_SOURCE_TARGET` | 写入目标解析为与任一输入源文件相同的底层实体（路径/设备号+inode/URI 句柄一致），在打开目标写入前阻断。 |
| `15` | `InvalidPath` | `INVALID_PATH` | 路径包含绝对前缀、`..` 逃逸、NUL/控制符、不可解冲突（策略为拒绝改名）、软链接越界，或对 `DIR` 条目调用 `read_at`。 |
| `16` | `SessionLocked` | `SESSION_LOCKED` | 对已锁定、已撤销、已释放或不存在的 `SessionHandle` 发起 `list` / `read_at` / `export` / `verify_all`。 |
| `17` | `InvalidArgument` | `INVALID_ARGUMENT` | 调用方参数违背契约（如 `create` 传入空口令、非法 `Budget` 参数、创建 `chunk_size` 不在合法 2 的幂集合、WASM JS 包装层对 64 位整数参数传入非 `BigInt` 类型如 `Number`/`string`、目标缓冲非法）。 |

### 2.2 结构化错误载体与脱敏规则
```rust
pub struct ApateError {
    pub code: ApateErrorCode,       // 稳定数值码 1..=17
    pub reason: &'static str,       // 静态英文机器可读细分子类，如 "kdf_mem_budget_exceeded"
    pub safe_message: String,       // 脱敏英文诊断摘要，仅用于日志/排错，UI 须按 code 本地化
    pub object_id: Option<u64>,     // 仅数字标识，不含文件名
    pub chunk_index: Option<u64>,   // 仅数字块号
    pub detail_u64: Option<u64>,    // 如请求的内存 KiB、偏移或预期字节数
}
```
- **绝对脱敏红线**：`reason` 与 `safe_message` **严禁**包含原始文件名、内部目录路径、宿主绝对路径、Android `content://` URI、口令字符、恢复密钥字符、原始密钥字节或明文内容片段。

---

## 3. 核心抽象与资源预算（`RandomReadAt`、`Budget`、`CancelToken`）

### 3.1 I/O 与源/目标能力抽象
```rust
pub trait RandomReadAt: Send + Sync {
    /// 容器逻辑总字节数（固定且精确；MP4 适配层下为 uuid 盒内载荷长度）
    fn len(&self) -> u64;
    /// 是否支持 O(1) 随机定位（false 时 inspect 返回 LocalCopyRequired）
    fn can_seek(&self) -> bool { true }
    /// 从绝对偏移 `offset` 精确读取 `buf.len()` 字节（允许循环填充直至填满或 EOF 返回 Corrupt/Io）
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ApateError>;
    /// 可选实体标识（dev+ino / 规范路径 / 平台句柄键），用于同源目标阻断
    fn entity_id(&self) -> Option<EntityIdentity> { None }
}

pub struct OffsetSliceReader<R: RandomReadAt> {
    inner: R,
    base_offset: u64,
    slice_len: u64,
}
// 所有读取均在 u64 内验证 offset.checked_add(buf.len() as u64) <= Some(slice_len)，
// 且 base_offset.checked_add(offset) 无溢出后再委托给 inner.read_exact_at。
```

### 3.2 `Budget` 与 `CancelToken`
```rust
pub struct Budget {
    pub max_header_bytes: u32,          // 默认 65_536，硬上限 65_536
    pub max_kdf_mem_kib: u32,           // 标准默认 65_536，受限端默认 32_768
    pub max_manifest_bytes: u64,        // 标准默认 67_108_864 (64 MiB)，受限端 16_777_216
    pub max_manifest_entries: u32,      // 标准默认 1_000_000，受限端 100_000
    pub max_chunk_size: u32,            // 标准默认 4_194_304 (4 MiB)，受限端 262_144
    pub max_dir_depth: u16,             // 默认 64，硬上限 64
    pub max_thumbnail_bytes: u32,       // 标准默认 4_194_304 (4 MiB)，受限端 1_048_576 (1 MiB)，硬上限 4_194_304
    pub max_single_read_at_bytes: u64,  // 默认 4_194_304 (4 MiB)，硬上限 16_777_216
    pub max_mp4_top_level_boxes: u32,   // 默认 65_536，硬上限 262_144
    pub max_object_key_cache: usize,    // 默认 64，受限端 16，硬上限 256
}

/// 线程安全、可克隆、幂等取消令牌（内部为 Arc<AtomicBool>）
pub struct CancelToken { /* private */ }
impl CancelToken {
    pub fn new() -> Self;
    pub fn cancel(&self);               // 幂等，Release/SeqCst 写 true
    pub fn is_cancelled(&self) -> bool; // Acquire/SeqCst 读
}
```
- `Budget::validate()` 检查任何超过规范绝对硬上限的配置均返回 `INVALID_ARGUMENT`，防止调用方绕过安全天花板。
- **封装已验证头结构（`P1-05-IO-01`）**：`PublicHeader`、`PassphraseSlot`、`RecoverySlot`、`ManifestHeader`、`ManifestEntry` 在 Rust 中所有字段均为**私有**，仅通过 `parse_and_validate(...)` 构造，保证 `chunk_size` 恒为 `[16_384..=4_194_304]` 内的 2 的幂（杜绝除零与未校验算术）。

---

## 4. 九大核心操作语义契约

所有操作在入口第一行（执行任何底层 I/O 之前）**必须首检** `cancel.is_cancelled()`，若为 `true` 立即返回 `Err(Cancelled)`（**0 次底层读取、0 B 写出**）。

### 4.1 `inspect`
- **签名**：`inspect(source: &dyn RandomReadAt, mode: InspectMode, budget: &Budget, cancel: &CancelToken) -> Result<InspectResult, ApateError>`
  - `InspectMode`: `Auto | SafeV2Only | LegacyV1Only`
- **前置**：若 `!source.can_seek()` 且无法随机访问，返回 `LocalCopyRequired`。严格只读，永不修改来源。
- **行为**：按 [SPEC.md](SPEC.md) §3.2 与 §9.3 确定性识别。
- **输出（`InspectResult`）**：
  - `SafeV2Standalone(SafeV2PublicInfo)`
  - `SafeV2Mp4Wrapped { public_info: SafeV2PublicInfo, box_payload_offset: u64, box_payload_len: u64, used_largesize: bool, mp4_box_count: u32 }`
  - `Mp4NoApatePayload { mp4_box_count: u32, legacy_v1_structure_hint: bool }`（仅 `InspectMode::Auto` 返回，映射公共状态 `NO_APATE_PAYLOAD(13)`；`legacy_v1_structure_hint == true` 仅作候选提示，绝不自动按 V1 还原。在 `InspectMode::SafeV2Only` 下直接返回 `Err(NoApatePayload(13))`；非 `.apate`/非 MP4 输入在 `SafeV2Only` 下返回 `Err(Unsupported(1))`）
  - `LegacyV1 { confidence: V1Confidence /* KnownMask | StructureOnly */, mask_id: Option<String>, expected_layer_plain_len: u64 }`（`StructureOnly` 同步提示客户端必须经用户明确确认；核心层不会静默还原）
- **`SafeV2PublicInfo` 字段**（仅公开信息，零私密泄露）：
  `format_major`, `format_minor`, `cipher_suite_id`, `required_features`, `optional_features`, `snapshot_id`, `chunk_size`, `slot_count`, `has_recovery_slot`, `kdf_profile_id`, `kdf_mem_kib`, `kdf_t_cost`, `kdf_p_cost`, `exceeds_kdf_budget: bool`, `exceeds_manifest_budget: bool`, `manifest_ciphertext_len`, `payload_region_len`, `archive_total_len`。

### 4.2 `plan_create`
- **签名**：`plan_create(sources: &[SourceInput], appearance: &AppearanceSpec, target_caps: &TargetCapabilities, options: &CreateOptions, budget: &Budget, cancel: &CancelToken) -> Result<CreatePlan, ApateError>`
- **行为**：
  1. 遍历来源清单，**绝不跟随软链接**；将软链接、不可读项、超长路径、非法名称、重名冲突项逐一登记至 `excluded_items` 或 `conflicts`，严禁静默丢弃。
  2. 校验 `target_caps.target_entity_id` 与所有 `sources`（及可选公开 MP4 源文件）互不相同；命中同源立即返回 `SameSourceTarget`。
  3. 确定性分配升序 `object_id`（`1, 2, ...`），在内部**持有经校验的 `Budget` 快照**（供后续 `create` 与回读 `verify_all` 一致执行，含 `max_kdf_mem_kib`、`max_thumbnail_bytes` 等；若规划的缩略图超过 `budget.max_thumbnail_bytes`，在 `plan_create`/`create` 立即返回 `RESOURCE_LIMIT(6)`），精确预估 `estimated_manifest_ciphertext_bytes`、`estimated_payload_region_bytes`、`estimated_archive_bytes`、`estimated_temp_bytes`、`readback_supported` 及公开可见范围摘要（供 UI 隐私预览）。
  4. 若选择 MP4 外观，流式预检公开 MP4（`ftyp`、无 `size == 0`、无既有 Apate UUID、盒数 `<= max_mp4_top_level_boxes`）；不合规则直接拒绝该外观（返回 `Unsupported` / `Corrupt` / `ResourceLimit`），提示用户改选独立 `.apate`，**绝不静默改换输出类型**。

### 4.3 `create`
- **签名**：`create(plan: &CreatePlan, creds: &CreateCredentials, appearance: &AppearanceSpec, target: &mut dyn ArchiveTargetSink, progress: &mut dyn ProgressSink, cancel: &CancelToken) -> Result<CreateResult, ApateError>`
- **输入约束**：
  - `creds.passphrase`（`Zeroizing<Vec<u8>>`）：原始 UTF-8，长度 `1..=4_096`（空口令返 `InvalidArgument`，超 `4_096 B` 返 `ResourceLimit`）。
  - `creds.kdf_profile`：`Standard`（默认）或 `LowMemory`（显式选择）；若超过 `Budget.max_kdf_mem_kib` 返 `ResourceLimit`。
  - `creds.enable_recovery_key: bool`：为 `true` 时，使用 OS CSPRNG 生成独立 32 B `recovery_key`，并在 `CreateResult` 中以 `Option<Zeroizing<RecoveryKeyFormatted>>` 仅返还一次，绝不落盘或记录日志。
  - `options.chunk_size`：默认 `65_536`，须为 `16_384..=4_194_304` 内 2 的幂（否则 `InvalidArgument`）。
- **写出、同源防篡改与回读验证**：
  1. 再次阻断 `SameSourceTarget`（写入打开前）。
  2. 全程监测每项源文件的实际读出字节数（及两遍写入时的 SHA-256）；若与 `plan` 不一致立即中止，返回 `SourceChanged` 并清理临时目标。
  3. 对每个文件（含空文件的 16 B 结束块）流式加密并累加 `content_sha256`；生成随机 `snapshot_id`、`DEK`、`kdf_salt`、`wrap_nonce`、`manifest_nonce`；封装密钥槽、计算 `header_sha256`、加密目录并完成写入。
  4. 中途任何错误（取消、磁盘满、源变化、I/O 错误）立即中止并删除未完成临时文件，返回附带 `CleanupReport` 的错误，原件与已有目标保持不变（`P1-05-IO-01`）。
  5. 写完并 `flush/sync` 后：若目标支持独立重开，**必须**通过新句柄执行完整 `verify_all` 后才原子提交，返回 `verification_status = VerifiedAll`；若目标不支持回读，显式返回 `verification_status = WriteUnverified`（或按调用模式返回 `WriteUnverified` 状态），严禁假称完整验证。

### 4.4 `unlock`
- **签名**：`unlock(source: Arc<dyn RandomReadAt>, credential: UnlockCredential, budget: &Budget, cancel: &CancelToken) -> Result<SessionHandle, ApateError>`
  - `UnlockCredential`: `Passphrase(Zeroizing<Vec<u8>>) | RecoveryKey(Zeroizing<String>)`
- **行为**：
  1. 首检 `CancelToken`；验证 `budget.validate()`；执行 [SPEC.md](SPEC.md) §3.2 头部与密钥槽完整解析及 `header_sha256` 校验。
  2. **KDF 前预算早检**：在执行高成本 Argon2id 之前，先检查 `header.manifest_ciphertext_len <= budget.max_manifest_bytes`（超限立即返 `ResourceLimit(6)`，避免耗费 KDF 后才拒收目录）。
  3. 若为 `Passphrase`：检查 `passphrase.len() == 0` → `AuthFailed`、`> 4_096` → `ResourceLimit`；在分配前检查 `slot.argon2_m_cost_kib <= budget.max_kdf_mem_kib` → `ResourceLimit`；确保本会话并发 KDF `<= 1`；派生 `kek_pass` 并解包 `DEK`（失败返 `AuthFailed`）。
  4. 若为 `RecoveryKey`：确认存在 Slot 1（否则返 `AuthFailed`）；按 [SPEC.md](SPEC.md) §4.3 解析并校验 24 位校验和（失败返 `AuthFailed`）；派生 `kek_rec`（无需 Argon2id，可在 32 MiB 设备执行）并解包 `DEK`。
  5. 检查 `CancelToken`；读取并 AEAD 解密目录（失败返 `AuthFailed`）；按 [SPEC.md](SPEC.md) §6.2–§6.3 执行版本/能力与全部目录安全、反 OOM 及数据区划分校验（失败按优先级返 `Unsupported` / `ResourceLimit` / `Corrupt`）。注：单张缩略图超过 `budget.max_thumbnail_bytes`（但 `<= 4 MiB`）**不阻断** `unlock`。
  6. 立即清零临时口令、恢复密钥与 `kek`，创建并返回可撤销的 `SessionHandle`（内部持有已校验的 `Budget` 快照供 `list`/`read_at`/`export` 使用）。此时会话状态为 **`UnlockedNotVerified`**（`verified_all = false`）。

### 4.5 `list`
- **签名**：`list(session: &SessionHandle, query: &ListQuery, cancel: &CancelToken) -> Result<ListPage, ApateError>`
- **行为**：首检 `CancelToken` 与会话活跃性（锁定后返 `SessionLocked`）。纯内存查询已认证目录，产生 **0 次底层数据区 I/O**。
- **`ListQuery`**：`parent_id: Option<u64>`、`recursive: bool`、`kind_filter: Option<DirOrFile>`、`name_contains_utf8: Option<String>`、`sort_by: ListSort`（`ObjectIdAsc | NameAsc | CaptureTimeDesc | MtimeDesc`）、`offset: u32`、`limit: u32`（上限 `1_000` / 页）。
- **返回**：仅返回 `DIR` 与 `FILE` 条目；`ENTRY_KIND_THUMBNAIL` 不作为独立文件列出，而是以 `thumbnail: Option<ThumbnailRef { object_id, plain_len, mime }>` 挂载于所属 `FILE` 条目上。

### 4.6 `read_at`（含 `P1-05-AEAD-01`、`P1-05-32BIT-01`）
- **签名**：`read_at(session: &SessionHandle, object_id: u64, offset: u64, dst: &mut [u8], cancel: &CancelToken) -> Result<usize, ApateError>`
- **严格语义（必须逐条满足）**：
  1. 首检 `CancelToken` → `Cancelled`（0 次底层读）。
  2. 检查 `session` 活跃性 → `SessionLocked`。
  3. 查找 `object_id`：不存在 → `OutOfBounds`；若 `kind == DIR` → `InvalidPath`；仅 `FILE` 与 `THUMBNAIL` 允许读取。若 `kind == THUMBNAIL` 且 `entry.plain_len > session.budget.max_thumbnail_bytes as u64`，立即返回 **`ResourceLimit(6)`**（仅拦截该缩略图读取，不影响主文件读取与导出）。
  4. 边界检查（全在 `u64` 内完成，`P1-05-32BIT-01`，预算取自 `session` 内持有的 `Budget` 快照）：
     - 若 `offset > entry.plain_len` → `OutOfBounds`。
     - 若 `(dst.len() as u64) > session.budget.max_single_read_at_bytes` → `ResourceLimit`。
     - **`len == 0` 语义（`P1-05-AEAD-01`）**：若 `dst.is_empty()`，在通过以上第 1–4 步全部检查后，**立即返回 `Ok(0)`**；**执行 0 次数据区读取，不增加已验证范围记账**。
     - 若 `offset == entry.plain_len` 且 `!dst.is_empty()`：返回 `Ok(0)`（标准 EOF，0 次数据区读取）。
  5. 计算实际可读长度（先在 `u64` 内截断再安全转 `usize`，`P1-05-32BIT-01`）：
     - `let remaining_u64 = entry.plain_len - offset;`
     - `let to_read_u64 = remaining_u64.min(dst.len() as u64);`
     - `let to_read = usize::try_from(to_read_u64).map_err(|_| ResourceLimit)?;`
  6. 仅定位覆盖 `[offset, offset + to_read_u64)` 的最小连续块区间 `[first_chunk ..= last_chunk]`，从会话 LRU 缓存获取或派生该对象的 `(object_key, object_nonce_prefix)`（避免每块重做 HKDF，`P1-05-AEAD-01`）。
  7. 逐块循环（每块开始前检查 `CancelToken` 与会话锁定状态）：读入有界预分配密文缓冲 → 验证 Poly1305 标签 → 验证通过后再将所需片段拷贝至 `dst`；**任意块 AEAD 失败立即清零临时明文缓冲，返回 `AuthFailed`，严禁向 `dst` 写入失败块的任何字节**。

### 4.7 `export`
- **签名**：
  - 预览：`plan_export(session: &SessionHandle, selection: &ExportSelection, target_fs: &TargetFsProfile, policy: &ExportPolicy, cancel: &CancelToken) -> Result<ExportPlan, ApateError>`
  - 执行：`export(session: &SessionHandle, plan: &ExportPlan, sink: &mut dyn ExportTargetSink, progress: &mut dyn ProgressSink, cancel: &CancelToken) -> Result<ExportReport, ApateError>`
- **行为**：
  1. `plan_export` 依据 [SPEC.md](SPEC.md) §6.4 计算全部确定性路径映射、保留名/大小写/Unicode/长度冲突以及已有文件碰撞清单，写入前向调用方完整展示。
  2. `export` 仅导出选定的 `DIR`（含空目录）与 `FILE`（**不单独导出 `THUMBNAIL`**）：
     - 对空文件（`plain_len == 0`），**必须**读取并认证其 16 B `is_final = 1` 结束块并比对 `content_sha256 == SHA-256(b"")` 后才在目标位置创建 0 字节文件（`P1-05-AEAD-01`）。
     - 对非空文件，按块认证解密并流式写入临时目标，同时累加 `SHA-256` 校验 `entry.content_sha256`；全部块与摘要均通过后提交该文件。
     - 中途遇 AEAD 失败、损坏、取消、空间满或撤权：**立即中止当前文件写入、删除未完成临时文件**（`P1-05-IO-01`），在 `ExportReport` 中精确列出 `succeeded_items`、`failed_items`（附错误码与 `object_id`）、`cleanup_reports`、`name_mappings`、`scope`（`PartialSelection` vs `FullArchive`）与 `unverified_remaining_count`。
  3. **严禁伪报全量成功**：凡存在任意失败项、被跳过项或未涵盖全部条目时，均不得将结果标记为整包完整验证通过。

### 4.8 `verify_all`
- **签名**：`verify_all(source: Arc<dyn RandomReadAt>, credential: UnlockCredential, budget: &Budget, progress: &mut dyn ProgressSink, cancel: &CancelToken) -> Result<VerifyAllReport, ApateError>`
  - 注：允许提供便捷重载接受已解锁会话的独立源句柄重开验证，但**必须重新完整遍历并认证头部、目录及全部对象的所有数据块**，严禁复用任何历史局部读取缓存或历史通过标记。
- **行为与结果**：
  - 按 [SPEC.md](SPEC.md) §8 逐项检验全部 `FILE` 与 `THUMBNAIL` 对象的每一块 AEAD 与完整 `content_sha256`。
  - `VerifyAllReport` 明确区分：
    - `status`: `VerifiedAll | Failed`
    - `files_verified_count`, `files_total_count`, `thumbnails_verified_count`, `thumbnails_total_count`, `bytes_verified`
    - `first_failure: Option<ItemVerificationFailure>`（含 `object_id`, `kind`, `chunk_index`, `error_code`）
    - `appearance_note: Option<AppearanceVerifyNote>`（MP4 封装时固定标注 `public_media_not_cryptographically_authenticated = true`）

### 4.9 `lock` 与 `cancel`
- **`lock(session_handle) -> Result<LockReport, ApateError>`**：
  1. **严格幂等**：重复调用、传入已销毁句柄或跨语言层传入无效句柄（如 JNI `handle <= 0`）均返回 `Ok(LockReport { already_locked: true, ... })`（FFI 状态码 `OK(0)`），绝不崩溃或 UB；而数据操作传入 `handle <= 0` 或失效句柄必须返回 `SESSION_LOCKED(16)`。
  2. 原子地从句柄表移除该会话、置会话撤销标志为 `true`、触发关联内部 `CancelToken` 终止所有进行中的 `read_at`/`export`/`verify_all`/预取任务。
  3. 当最后一个在途操作的 `Arc` 退出时，`Drop` 自动通过 `Zeroizing` 清零 `DEK`、`manifest_key`、全部缓存的 `object_key` 及预分配明文/密文 scratch 缓冲。
  4. 平台端收到 `lock` 完成通知后必须同步清理内存缩略图缓存、隐藏私有界面帧，阻止任何迟到异步回调恢复旧内容（`P1-05-CANCEL-01`、`A02`）。
- **`cancel(cancel_handle) -> Result<(), ApateError>`**：
  - 严格幂等；立即设置原子取消标志；浏览器端若关联短命 Argon2id Worker，由外部控制器立即调用 `worker.terminate()` 并丢弃后续消息。

---

## 5. 十项强制工程约束落实清单（审查轮次 R1 §3.2 + R2 §3.3 全部纳入）

本节逐条将十项强制约束转化为不可豁免的实现契约与可测验收条款，并与 [VECTOR-PLAN.md](VECTOR-PLAN.md) 的具体测试向量绑定。

| 编号 | 适用模块 / 工作包 | 强制接口与实现条款 | 可测验收条款 |
|---|---|---|---|
| **`P1-05-JNI-01`** | `apate-jni` / `P1-08` | 1. 严禁使用 `Box::into_raw` / `Box::from_raw` 裸指针跨 JNI 传递 `Session` 或 `CancelToken`。<br>2. 必须维护进程级单调递增非复用句柄表：`static HANDLES: LazyLock<Mutex<HashMap<u64, Arc<Entry>>>>`（`0` 恒为无效句柄）。<br>3. `destroy`/`lock` 从表移除句柄并置原子撤销位；在途 JNI 调用持有克隆后的 `Arc`，安全收尾后自动释放，杜绝并发 UAF 与双释放。<br>4. 每次 JNI 回调 Java/Kotlin 后必须立即 `env.exception_check()`；若存在挂起异常，提取非敏感异常类型后调用 `env.exception_clear()` 并转为 `ApateError`（`Io`/`ReauthRequired`/`Cancelled`），禁止带异常继续调用 JNI。<br>5. 所有 `extern "system"` 入口包裹 `catch_unwind`，严禁 Rust panic 跨越 FFI。 | 并发多线程压测 `read_at` 与 `lock`/`destroy` 竞争、重复调用 `destroy`、使用失效句柄调用、Java 回调主动抛异常：全部 0 崩溃、0 UAF、返回 `SESSION_LOCKED(16)` / `IO(7)` / `OK(0)`，映射向量 `TV-S04-06`、`TV-D02-01`。 |
| **`P1-05-32BIT-01`** | `apate-core`, `apate-jni`, `apate-wasm` / `P1-06..09` | 所有文件偏移、容器总长、剩余字节与切片长度计算必须在 `u64` 内使用受检算术完成，转换至 `usize` 前必须先在 `u64` 域截断：`let n = remaining_u64.min(buf.len() as u64); usize::try_from(n)?`。禁止对任意 `u64` 偏移或明文长度直接 `as usize`。 | 在 `wasm32-unknown-unknown` 与 32 位目标单元测试及 `>4 GiB` 稀疏测试中，跨 `2^32` 偏移与超 `u32::MAX` 请求无静默截断或回绕，映射向量 `TV-D01-03`。 |
| **`P1-05-WASM-01`** | `apate-wasm` / `P1-09` | 1. JS 包装层在调用 `wasm-bindgen` 前对每个 64 位整数参数显式拆分校验：`typeof v !== "bigint"` 立即抛出结构化 **`INVALID_ARGUMENT(17)`**；为 `BigInt` 但 `v < 0n \|\| v > 0xffff_ffff_ffff_ffffn` 立即抛出结构化 **`OUT_OF_BOUNDS(4)`**，阻止 `BigInt.asUintN` 静默回绕。<br>2. Rust 侧调用 JS `readAt`/`writeChunk` 回调不得吞掉 `JsValue` 异常，须映射为结构化 `ApateError` 并中止当前操作。<br>3. 离线发布包必须内嵌 `.wasm` 字节并在内存解码后调用 `initSync({ module })`，彻底剔除 `wasm-pack --target web` 默认的 `fetch(...)` 分支，确保 `file://` 断网冷启动 **0 网络请求**。 | `BigInt` 越界用例（`-1n`、`2n**64n`）抛 `OUT_OF_BOUNDS(4)`，普通 `Number` 等非法类型抛 `INVALID_ARGUMENT(17)`；JS 回调抛错触发中止与清理；全新离线浏览器配置 `file://` 冷启抓包确认 0 外部请求，映射向量 `TV-D01-04`、`TV-X01-01`。 |
| **`P1-05-IO-01`** | `apate-core`, `apate-cli`, `apate-jni`, `apate-wasm` / `P1-06..09` | 1. 所有预算项（头长、KDF 内存、目录长、条目数、分块尺寸、MP4 盒数、单次读长）必须在分配内存和发起对应读操作**之前**检查并返 `RESOURCE_LIMIT(6)`。<br>2. 头结构字段全部私有，仅由校验构造器产出，从类型系统杜绝 `chunk_size == 0` 除零。<br>3. 全部密钥、口令、恢复密钥、子密钥及失败块明文缓冲均以 `Zeroizing` 包裹；AEAD 失败时零字节交付并立即清零。<br>4. 流式 `create` / `export` 遇任何中途失败立即中止、关闭并删除未完成临时目标（或 `WritableStream.abort()`），返回准确 `CleanupReport`。 | 超预算输入在 0 堆分配前返回 `RESOURCE_LIMIT(6)`；中途块损坏导出时输出哨兵零污染、临时文件已被删除且已有目标不变，映射向量 `TV-S01-03`、`TV-S02-07`、`TV-S04-02`。 |
| **`P1-05-CANCEL-01`** | 全端（含 R2 补强） / `P1-06..09` | 1. **R2 补强条款**：所有 `inspect`、`plan_create`、`create`、`unlock`、`list`、`read_at`、`export`、`verify_all` 入口必须在**任何底层 I/O（含首次 8 B / 128 B 头部读取）之前**首检 `CancelToken`；预取消验收红线为 **0 次底层读取、0 B 输出、`CANCELLED(5)`**。<br>2. 浏览器 Argon2id 每次派生必须拉起独立短命 Web Worker 与独立 WASM 实例；成功、失败或取消均由外部控制器立即 `worker.terminate()` 并按请求代际（`generation_id`）丢弃任何迟到消息。<br>3. `cancel()` 与 `lock()` 严格幂等，迟到异步回调严禁恢复已锁定会话。 | 预取消计数桩实测 `read_calls == 0 && bytes_read == 0 && bytes_written == 0`；浏览器中取消 64 MiB Argon2id 后 `terminate()` 立即生效、迟到消息被丢弃、线性内存随 Worker 销毁释放，映射向量 `TV-S04-01`、`TV-S04-06`。 |
| **`P1-05-MP4-01`** | `apate-mp4` / `P1-07` | 1. MP4 封装与换面具写入前阻断同源路径，返回 `SAME_SOURCE_TARGET(14)`。<br>2. 顶层盒扫描与源 MP4 复制全程流式执行（固定 `<= 64 KiB` 复制缓冲），禁止将完整 MP4 读入内存。<br>3. `Budget.max_mp4_top_level_boxes` 默认 `65_536`（硬上限 `262_144`），兼容分片 `fMP4` 且阻断盒数洪水（`RESOURCE_LIMIT(6)`）。<br>4. 严格区分无载荷普通 MP4（`NO_APATE_PAYLOAD(13)`）、他厂 UUID（忽略）与重复/损坏 Apate UUID（`CORRUPT(2)`）。 | 同源写入返回 `SAME_SOURCE_TARGET(14)` 且源字节零变化；`fMP4`（>1,000 盒）正常通过；超 `65,536` 盒返 `RESOURCE_LIMIT(6)`；普通 MP4 返 `NO_APATE_PAYLOAD(13)`、损坏/重复 Apate UUID 返 `CORRUPT(2)`，映射向量 `TV-M01-04`–`06`。 |
| **`P1-05-SCOPE-01`** | 文档与验收口径 / `P1-06..10` | 所有支持范围表、性能对比与发布说明必须按真实实测的 `(OS/设备型号/内存档, 浏览器/引擎版本, CPU 架构/页大小, 样本尺寸与项数, 密码库具体实现)` 分栏披露；明示 P1-04 的 AES-256-GCM 基线为便携软件 `fixslice`、桌面测量仅来自单台 Apple M4/16 GiB macOS、Android P1-04-R2 仅覆盖 API 36 ARM64 4 KiB 页非低内存模拟器；严禁跨设备/跨尺寸/跨浏览器外推。 | 任何工作包交付报告与对外支持表须包含实测环境元数据及明确 `NOT_RUN` 栏，无跨环境推断声明，映射 `DECISIONS.md` §5 与 `VECTOR-PLAN.md` §5。 |
| **`P1-08-ELF-16KB`** | `apate-jni` / `P1-08` | Android 生产 `.so` 构建必须强制携带链接参数 `-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384`，并确保 APK 内未压缩 `.so` 符合 16 KiB zip 对齐。 | P1-08 验收必须三项同时实测 `PASS`：① `llvm-readelf -l` 所有 `PT_LOAD` 段 `Align >= 0x4000`；② APK `zipalign -P 16 -c` 通过；③ 在真实 **16 KiB 页模拟器**（`_SC_PAGESIZE == 16384`）加载 `.so` 并完成解密与随机读，禁止仅凭编译参数宣称通过，映射向量 `TV-D02-01`。 |
| **`P1-05-AEAD-01`** | `apate-core` / `P1-06` | 1. `read_at(len=0)` 须完整校验 `CancelToken`、会话活跃性、`object_id` 合法性（拒绝 `DIR`）与边界 `offset <= plain_len`，返回 `Ok(0)` 且执行 0 次数据读取、不增加验证覆盖。<br>2. 空文件（`plain_len == 0`）拥有 1 个 16 B `is_final = 1` 认证结束块；`export` 空文件与 `verify_all` 必须认证该结束块及 `content_sha256`。<br>3. 已解锁会话内维护有界 LRU 对象流上下文缓存（`(object_key, object_nonce_prefix)`），同对象跨块读取复用上下文，避免每块重做 HKDF。 | 空文件 `read_at(0, 0)` 0 读返 `Ok(0)`、`read_at(1, 0)` 返 `OUT_OF_BOUNDS(4)`；篡改空文件 16 B 结束块后 `export` 与 `verify_all` 均返 `AUTH_FAILED(3)`；同对象连续读 256 块仅触发 1 次 HKDF，映射向量 `TV-S03-01`、`TV-D01-05`。 |
| **`P1-05-JNI-02`** | `apate-jni` / `P1-08` | **含 R2 补强条款**：<br>1. JNI 桥必须在会话/读取器句柄内预分配并复用有界密文缓冲与明文缓冲，严禁逐块分配 `JByteArray` 或堆缓冲。<br>2. **密文缓冲容量强制按已验证 `header.chunk_size + TAG_LEN` 预分配**（受 `header.chunk_size <= budget.max_chunk_size` 约束；默认 64 KiB 分段 + 16 B 标签时最低 **`65_552 B`**，避免受限设备按 4 MiB 硬上限过度分配），确保单块密文+标签一次跨 JNI 回调完整读出，避免标签溢出触发额外回调。<br>3. 明文缓冲容量按 `header.chunk_size` 预分配（默认 `65_536 B`），通过每读取器 `Mutex` 保证读写独占访问；AEAD 失败及 `lock`/`destroy` 时 `Zeroizing` 清零。<br>4. 在会话句柄内缓存已验证 `PublicHeader` 与 `Manifest`，后续分块读取执行 **0 次头部重读**。 | 16 MiB / 64 KiB（256 块）顺序解密通过回调路径执行时：总回调读取次数 `== 256`（0 次头部重读、0 次因 16 B 标签拆分的二次回调），ART 堆增量接近 0（消除 P1-04-R2 观察到的 +68.7 MB 抖动），映射向量 `TV-D02-01`。 |

---

## 6. 跨平台绑定补充规范

### 6.1 Android JNI（`apate-jni`，`P1-08`）
- **句柄类型**：JNI 层统一传递 `jlong`（句柄表 `u64` 键按 `1..=i64::MAX` 单调递增，杜绝符号位歧义）。`lock(handle <= 0)` 与 `cancel(handle <= 0)` 严格幂等返 `OK(0)`；数据操作（`list`/`read_at`/`export`/`verify_all`）收到 `handle <= 0` 或失效句柄一律返 `SESSION_LOCKED(16)`。
- **大偏移安全**：所有来自 Java/Kotlin 的 `jlong` 偏移与长度先校验 `>= 0` 再转为 `u64`，负值一律返回 `OUT_OF_BOUNDS(4)`。
- **I/O 适配优先级**：
  1. 可借入 `ParcelFileDescriptor`（`pread64`）路径优先（严禁在 Rust 侧 `close` 借入 fd，由 Kotlin 保持所有权）。
  2. 自定义 `RandomReadAt` 回调路径（适配顺序/虚拟/SAF 数据源）：按会话已验证 `header.chunk_size + 16`（`<= budget.max_chunk_size + 16`）预分配并复用 Direct `ByteBuffer` 或单个固定 `JByteArray`，满足 `P1-05-JNI-02`。
- **播放器集成（`A02`）**：Android 媒体播放器通过自定义 `DataSource` 直接调用 `read_at`，按需解密当前窗口，无需启动本地 HTTP 服务器，锁定立即撤销会话并清空解码器缓冲。

### 6.2 浏览器 WASM（`apate-wasm`，`P1-09`）
- **双 Worker 职责划分**：
  - **短命 KDF Worker**：仅负责执行 `Argon2id`（或完整 `unlock` 密钥派生步骤），得出 32 B `argon2_raw_key` / `kek_pass` 传回后立即 `terminate()`，回收 19–64+ MiB 只增不缩的 WASM 线性内存。
  - **数据读取 Worker**：持有轻量化 WASM 实例（无 Argon2id 64 MiB 膨胀），按需通过 `File.slice(offset, offset + len)` 分段读取并解密目标块。
- **保存能力分级**：优先使用流式保存（如 File System Access API `FileSystemWritableFileStream`），仅在经实测确认的体积上限内允许小文件内存 `Blob` 下载；超限或浏览器不支持时明确提示并引导使用离线 `apate-cli`，绝不静默回退至无限内存缓存或远端上传。

### 6.3 独立命令行工具（`apate-cli`，`P1-06`）
- 作为离线恢复基准与跨端黄金对照，提供零网络、单二进制子命令：
  - `apate inspect <input>`
  - `apate create --out <target> [--kdf standard|low-memory] [--recovery-key] [--mp4-cover <cover.mp4>] <inputs...>`
  - `apate list <input>`
  - `apate export <input> --out-dir <dir> [--item <object_id>...] [--plan-only]`
  - `apate verify <input>`
- 口令与恢复密钥支持交互式 TTY 无回显读取、环境变量文件描述符或 `--passphrase-fd`（**禁止**在诊断日志或错误输出中回显凭据，亦不推荐经命令行明文参数传入生产口令）。
