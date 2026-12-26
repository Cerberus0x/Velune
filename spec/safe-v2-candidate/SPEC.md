# Apate Safe V2 候选二进制格式规范（`0.1-candidate`）

> [!CAUTION]
> **候选草案 `0.1-candidate`，未冻结（NOT FROZEN）。**
> 本规范仅批准作为 `P1-06` 至 `P1-09` 的实现与跨端验证依据，**不构成**生产格式、正式魔数、正式 UUID、正式 ABI 或对外长期兼容承诺。生产格式冻结、正式魔数/UUID 确认及长期兼容性承诺留归 **`P1-10` 独立安全评审与架构负责人终验**。
>
> **状态边界**：依据 `ADR-02`，Legacy V1 保持既有行为不变（见 `docs/formats.md`）；一旦输入命中 Safe V2 候选魔数或 Apate Safe V2 候选 MP4 `uuid`，后续任何版本不支持、资源超限、结构损坏或认证失败均**严禁降级按 Legacy V1 处理**。

---

## 1. 范围、约定与设计目标

### 1.1 规范依据与范围
- **架构依据**：`ADR-01`、`ADR-02`、`ADR-06` 至 `ADR-09`（已定边界），以及 `P1-04-R1` / `P1-04-R2` 架构裁定书批准的 `ADR-03`、`ADR-04`、`ADR-05` 候选方向与十项强制工程约束。
- **验收映射**：对应 `docs/verification.md` 的 `G02`，并为 `S01`–`S04`、`D01`–`D02`、`M01`–`M02`、`X01` 提供逐字节可推导的判定依据。
- **目标读者**：未参与设计的独立实现者与复核者，依据本文件与 [INTERFACES.md](INTERFACES.md) 应能独立推导每一字段的偏移、字节序、校验条件、密码学上下文与错误返回。

### 1.2 字节序、编码与符号约定
- **Safe V2 容器内部端序**：`.apate` 容器内部所有多字节整数（`u16`、`u32`、`u64`、`i64`）统一采用**小端序（Little-Endian, LE）**。
- **外部 MP4 适配层端序**：第 9 节 MP4 顶层盒（ISO/IEC 14496-12）的 `box_size` 与 `largesize` 严格遵循 ISO BMFF 规范，采用**大端序（Big-Endian, BE）**。两层端序严格隔离，互不混用。
- **符号说明**：
  - `A || B` 表示字节序列拼接。
  - `u16_le(x)`、`u32_le(x)`、`u64_le(x)`、`i64_le(x)` 表示将整数按 LE 编码为 2/4/8 字节。
  - `[a..b)` 表示左闭右开字节偏移区间，长度为 `b - a`。
  - 所有偏移与长度运算必须使用 `u64` 受检算术（`checked_add` / `checked_sub` / `checked_mul`），任何溢出视为 `CORRUPT`（文件结构解析）或 `OUT_OF_BOUNDS`（调用参数越界）。
  - 错误名称（如 `UNSUPPORTED`、`CORRUPT`、`AUTH_FAILED`、`RESOURCE_LIMIT`、`NO_APATE_PAYLOAD`）与数值码以 [INTERFACES.md](INTERFACES.md) §2 为唯一定义。

### 1.3 自包含容器与核心不变式
1. **独立自包含**：每份 `.apate` 只读快照完整携带解锁、目录解析、内容读取与全量验证所需的全部公开及受保护结构；不依赖外部数据库、同名索引、原始面具、账号或原设备状态。
2. **外名无关**：修改外部文件名、扩展名或存放目录不得影响内部原名、目录树与字节恢复；文件名后缀仅用于 UI 提示，绝不参与格式判定或加密上下文。
3. **只读不可变快照**：修改内容、增删文件、更换口令、增删恢复密钥或更换外观均必须生成全新副本（使用全新的随机 `snapshot_id` 与随机 `DEK`），严禁跨不同内容复用加密上下文；换面具（仅替换外层 MP4）允许原样复制完整未修改的 `.apate` 受保护载荷至新目标并独立回读验证。
4. **零未认证空洞与零尾部垃圾**：在 `0.1-candidate` 中，公开头部、凭据解锁槽、加密目录清单、受保护数据区四段必须严格首尾相连，且文件实际长度必须精确等于 `archive_total_len`；数据区内所有对象区间必须对 `[payload_region_offset, payload_region_offset + payload_region_len)` 构成严格无重叠、无空洞的完整划分。
5. **非零随机源**：生产写入必须使用操作系统密码学安全随机源（OS CSPRNG），严禁将测试向量的确定性生成器带入正式写入路径。

---

## 2. 容器总体布局（`.apate`）

Safe V2 独立 `.apate` 容器由四个连续、无间隙区域组成：

```text
Offset 0
+-----------------------------------------------------------------------+
| Region 1: Fixed Public Header (128 B, 固定长度)                        |
+-----------------------------------------------------------------------+
| Region 2: Key Slots Area (header_total_len - 128 B; 108 B 或 188 B)   |
+-----------------------------------------------------------------------+  <- manifest_offset == header_total_len
| Region 3: Encrypted Manifest Region (manifest_ciphertext_len B)       |
|   = manifest_nonce (24 B) || manifest_ct (N B) || manifest_tag (16 B) |
+-----------------------------------------------------------------------+  <- payload_region_offset == manifest_offset + manifest_ciphertext_len
| Region 4: Encrypted Payload Region (payload_region_len B)             |
|   = Object_1 Chunks || Object_2 Chunks || ... || Object_K Chunks      |
+-----------------------------------------------------------------------+  <- archive_total_len == payload_region_offset + payload_region_len == source.len()
```

### 2.1 区域布局选择说明
将 `Encrypted Manifest Region` 紧邻 `Key Slots Area` 置于文件前部，使解锁与列目录具备前缀局部性（打开 50 GiB 归档时无需寻址至文件末尾即可完成解锁与分页浏览）；同时由于目录编码无压缩且每条目的固定段与 `content_sha256`（固定 32 B）长度在 `plan_create` 阶段即可精确确定，可定位目标上的创建器仍可在单遍流式加密数据区后回写前部 `[0..payload_region_offset)`。

### 2.2 全局 contiguity 不变式（`0.1-candidate` 强制校验）
解析器读取固定头部后必须验证以下全部等式（所有加法使用 `u64::checked_add`）：
1. `header_total_len >= 128` 且 `header_total_len <= Budget.max_header_bytes`（硬上限 `MAX_HEADER_BYTES = 65_536`）。
2. `manifest_offset == header_total_len as u64`。
3. `manifest_ciphertext_len >= MANIFEST_MIN_CIPHERTEXT_LEN`（`24 + 48 + 16 = 88 B`）且 `manifest_ciphertext_len <= MAX_MANIFEST_CIPHERTEXT_BYTES`（`67_108_864 B = 64 MiB`）。
4. `payload_region_offset == manifest_offset.checked_add(manifest_ciphertext_len)`。
5. `archive_total_len == payload_region_offset.checked_add(payload_region_len)`。
6. `archive_total_len <= MAX_ARCHIVE_TOTAL_LEN`（`1_099_511_627_776 B = 1 TiB`）。
7. `archive_total_len == actual_source_len`（对独立 `.apate` 为文件总长度；对 MP4 `uuid` 封装为该 `uuid` box 的逻辑载荷长度 `box_payload_len`）。

> 违背第 1 条中超出预算者返回 `RESOURCE_LIMIT`；违背第 3 条中超出 `Budget.max_manifest_bytes` 者在读取目录阶段返回 `RESOURCE_LIMIT`（详见 §3.2 校验顺序）；其余任一越界、溢出、间隙或长度不符均返回 `CORRUPT`。

---

## 3. 公开头部（Fixed Public Header，128 字节）

### 3.1 逐字节布局

| 偏移（十进制 / 十六进制） | 长度 (B) | 字段名 | 类型 | 语义与合法性约束 |
|---:|---:|---|---|---|
| `0` / `0x00` | `8` | `magic` | `[u8; 8]` | 候选魔数：`b"APATEV2\x00"`（十六进制 `41 50 41 54 45 56 32 00`）。**候选值，未冻结**。命中后锁死在 Safe V2 路径，严禁回退 V1。 |
| `8` / `0x08` | `2` | `format_major` | `u16` LE | 候选主版本：`0`（显式标识 `0.x` 冻结前候选系列）。`!= 0` → `UNSUPPORTED`。 |
| `10` / `0x0A` | `2` | `format_minor` | `u16` LE | 候选次版本：`1`（对应 `0.1-candidate`）。在 `format_major == 0` 下仅接受 `1`，其余 → `UNSUPPORTED`。 |
| `12` / `0x0C` | `2` | `cipher_suite_id` | `u16` LE | 密码套件编号：`1` = `XChaCha20-Poly1305 + HKDF-SHA256`。其余任意值 → `UNSUPPORTED`。 |
| `14` / `0x0E` | `1` | `slot_count` | `u8` | 凭据槽数量。`0.1-candidate` 合法值为 `1` 或 `2`。`0` → `CORRUPT`；`> 2` → `UNSUPPORTED`。 |
| `15` / `0x0F` | `1` | `reserved_flags` | `u8` | 保留字节，写入器必须填 `0`。读取器遇到非 `0` → `UNSUPPORTED`。 |
| `16` / `0x10` | `8` | `required_features` | `u64` LE | 必需能力位掩码。`0.1-candidate` 已知掩码 `SUPPORTED_REQUIRED_FEATURES = 0x0000_0000_0000_0000`。若 `(required_features & !SUPPORTED_REQUIRED_FEATURES) != 0`，**立即返回 `UNSUPPORTED`**，禁止猜测解释。 |
| `24` / `0x18` | `8` | `optional_features` | `u64` LE | 可选能力位掩码。`0.1-candidate` 写入器填 `0`；读取器忽略未知位，但**原样字节仍须纳入 `header_sha256` 与 AEAD AAD 认证**。 |
| `32` / `0x20` | `16` | `snapshot_id` | `[u8; 16]` | 128 位 CSPRNG 随机快照标识，绑定整份快照防跨包替换。全零 `[0u8; 16]` 视为未初始化损坏 → `CORRUPT`。 |
| `48` / `0x30` | `4` | `chunk_size` | `u32` LE | 数据分段明文上限。默认值 `65_536`（64 KiB）。合法集合：`16_384..=4_194_304`（16 KiB 至 4 MiB）且须为 **2 的整数次幂**（即 `{16 KiB, 32 KiB, 64 KiB, 128 KiB, 256 KiB, 512 KiB, 1 MiB, 2 MiB, 4 MiB}`）。`0`、非 2 的幂或 `< 16_384` 或 `> 4_194_304` → `CORRUPT`；合法但超出调用方 `Budget.max_chunk_size` → `RESOURCE_LIMIT`。 |
| `52` / `0x34` | `4` | `header_total_len` | `u32` LE | `Fixed Public Header + Key Slots Area` 总字节数。硬上限 `65_536 B`。`0.1-candidate` 中：`slot_count == 1` 时必为 `236`，`slot_count == 2` 时必为 `316`。 |
| `56` / `0x38` | `8` | `manifest_offset` | `u64` LE | 加密目录区起始偏移（相对 `.apate` 起点 `0`）。须等于 `header_total_len as u64`。 |
| `64` / `0x40` | `8` | `manifest_ciphertext_len` | `u64` LE | 加密目录区密文总长（含 24 B nonce 与 16 B tag）。合法范围 `88..=67_108_864`（硬上限 64 MiB）。 |
| `72` / `0x48` | `8` | `payload_region_offset` | `u64` LE | 受保护数据区起始偏移。须等于 `manifest_offset + manifest_ciphertext_len`。 |
| `80` / `0x50` | `8` | `payload_region_len` | `u64` LE | 受保护数据区总字节数（仅含空目录、无任何文件或缩略图时可为 `0`）。 |
| `88` / `0x58` | `8` | `archive_total_len` | `u64` LE | 整份 `.apate` 容器的精确总字节数。须等于 `payload_region_offset + payload_region_len` 且等于实际源长度（防尾部截断与尾部附加字节）。 |
| `96` / `0x60` | `32` | `header_sha256` | `[u8; 32]` | 整体公开头与密钥槽的无密钥完整性摘要：`SHA-256(fixed_header[0..96] || key_slots_bytes[128..header_total_len])`。 |

**固定头部总长度**：`96 + 32 = 128` 字节（`0x00..0x80`）。

### 3.2 头部校验与错误优先级（确定性执行顺序）
为保证各端对同一损坏或高版本输入返回完全一致的错误码，解析器在 `inspect` / `unlock` 中必须严格按以下顺序校验：

1. **首检取消**：检查 `CancelToken`，若已取消立即返回 `CANCELLED`（**0 次底层读取**，见 `P1-05-CANCEL-01`）。
2. **预算首检（读前）**：验证 `Budget.max_header_bytes >= 128`；若不足返回 `RESOURCE_LIMIT`（见 `P1-05-IO-01`）。
3. **魔数检查**：读取前 `min(source_len, 128)` 字节。若 `source_len < 8` 或 `[0..8] != b"APATEV2\x00"`，则不属于独立 Safe V2（由外层分派器处理；若来源已是已命中的 Apate MP4 `uuid` 载荷，则直接返回 `CORRUPT`）。
4. **最小头长检查**：命中魔数后，若 `source_len < 128`，返回 `CORRUPT`。
5. **版本与能力协商**：
   - `format_major != 0 || format_minor != 1` → `UNSUPPORTED`（`0.x` 候选期要求精确匹配；正式 `1.x` 系列的次版本兼容规则见 §3.3）。
   - `(required_features & !SUPPORTED_REQUIRED_FEATURES) != 0` → `UNSUPPORTED`。
   - `cipher_suite_id != 1` → `UNSUPPORTED`。
   - `reserved_flags != 0` → `UNSUPPORTED`。
   - `slot_count == 0` → `CORRUPT`；`slot_count > 2` → `UNSUPPORTED`。
6. **基本字段与预算检查（读槽前）**：
   - `snapshot_id == [0u8; 16]` → `CORRUPT`。
   - `chunk_size` 不在 `16_384..=4_194_304` 或非 2 的幂 → `CORRUPT`；超出 `Budget.max_chunk_size` → `RESOURCE_LIMIT`。
   - `header_total_len` 先按 `0.1-candidate` 精确校验：`slot_count == 1` 时必为 `236`，`slot_count == 2` 时必为 `316`（任何偏离或超过 `MAX_HEADER_BYTES = 65_536` 一律返回 `CORRUPT`）；再校验 `header_total_len <= Budget.max_header_bytes`（若调用方设定更小预算则读前返回 `RESOURCE_LIMIT`，避免把损坏的大头长误报为预算不足）。
   - `manifest_ciphertext_len < 88` 或 `manifest_ciphertext_len > MAX_MANIFEST_CIPHERTEXT_BYTES`（64 MiB）→ `CORRUPT`。
   - 检查 §2.2 全部 contiguity 等式及 `archive_total_len == source_len`；任一不符或溢出 → `CORRUPT`。
7. **读取密钥槽并校验 `header_sha256`**：
   - 再次检查 `CancelToken`；读取 `[128..header_total_len)`。
   - 计算 `SHA-256(fixed_header[0..96] || key_slots_bytes)` 并与 `fixed_header[96..128]` 逐字节比对；不符立即返回 `CORRUPT`（避免在损坏头/槽上浪费 Argon2id 内存与时间）。
8. **严格解析密钥槽**：按 §4 逐字段验证所有槽（无未解析余字节、槽类型/索引/长度合法、KDF 参数命中白名单）。
   - 注意：`inspect` 阶段**不因** `argon2_m_cost_kib > Budget.max_kdf_mem_kib` 或 `manifest_ciphertext_len > Budget.max_manifest_bytes` 而失败，而是在 `InspectResult` 中如实回报 `exceeds_kdf_budget` / `exceeds_manifest_budget` 与 `has_recovery_slot`，让受限设备可引导用户改用独立恢复密钥或切换桌面 CLI；真正的预算拒绝在 `unlock` 分配前执行（返回 `RESOURCE_LIMIT`）。

### 3.3 认证绑定与抗篡改说明
- `header_sha256` 是无密钥校验和，仅用于解锁前快速发现偶然损坏，**绝不作为密码学真实性依据**。
- 密码学真实性由两级 AEAD 共同构成（且无循环依赖）：
  1. 每个凭据槽的 `slot_aad` 绑定 `fixed_header[0..96]` 与该槽公开元数据，使任何针对 `archive_total_len`、`chunk_size`、`required_features`、`optional_features`、`slot_count` 或 KDF 参数的篡改（即使攻击者重算了 `header_sha256`）在解锁槽 AEAD 阶段即失败并返回 `AUTH_FAILED`。
  2. 加密目录清单的 `manifest_aad` 绑定 `header_sha256`（完整覆盖 `fixed_header[0..96]` 以及**全部**密钥槽字节 `[128..header_total_len)`），使任何针对“未被本次解锁使用的另一密钥槽”的篡改也在目录解密阶段立即失败并返回 `AUTH_FAILED`。

### 3.4 未来正式版版本协商规则（预留说明）
- `format_major == 0`：候选实验系列，仅允许精确 `(major, minor)` 匹配，不承诺跨实验次版本兼容。
- `format_major >= 1`（留归 P1-10 冻结时生效）：不同 `format_major` 一律返回 `UNSUPPORTED`；同 `format_major` 更高 `format_minor` 时，只要 `(required_features & !SUPPORTED_REQUIRED_FEATURES) == 0` 且基础区域布局兼容，可忽略未知 `optional_features` 读取，否则返回 `UNSUPPORTED`。

---

## 4. 凭据解锁槽（Key Slots Area）

凭据解锁槽紧随固定公开头部，从偏移 `128` 开始连续存放 `slot_count`（`1..=2`）个槽记录。所有有效槽各自使用独立包装密钥与独立随机 24 B nonce，认证包装**同一个 32 字节随机 DEK（Data Encryption Key）**。

```text
Passphrase (UTF-8) ─► Argon2id(v0x13) ─► HKDF-SHA256 ─► kek_pass ──┐
                                                                    ├─► XChaCha20-Poly1305 ─► 同一个 32 B 随机 DEK
Recovery Key (32 B) ───────────────────► HKDF-SHA256 ─► kek_rec  ──┘
                                                                                                    │
                                                                                             HKDF-SHA256 用途隔离
                                                                                                    │
                                                                           ┌────────────────────────┴────────────────────────┐
                                                                     manifest_key                                    object_key[id] +
                                                                   (加密目录清单)                                 object_nonce_prefix[id]
```

### 4.1 槽通用前置规则
- 每个槽以 4 字节帧头起始：`slot_type (u8)`、`slot_index (u8)`、`slot_len (u16 LE)`（`slot_len` 包含这 4 字节帧头自身）。
- `0.1-candidate` 强制槽位顺序与唯一性：
  - `slot_index == 0` **必选**且必须为 `SLOT_TYPE_PASSPHRASE (1)`。
  - 若 `slot_count == 2`，`slot_index == 1` 必须为 `SLOT_TYPE_RECOVERY (2)`。
  - 禁止重复槽类型、禁止乱序索引、禁止槽区尾部残留未解析字节；任一违反均返回 `CORRUPT`（未知 `slot_type > 2` 返回 `UNSUPPORTED`）。

### 4.2 槽类型 1：口令槽（`SLOT_TYPE_PASSPHRASE = 1`，固定 108 字节）

| 槽内偏移 | 长度 (B) | 字段名 | 类型 | 约束 |
|---:|---:|---|---|---|
| `0` | `1` | `slot_type` | `u8` | 固定 `1` |
| `1` | `1` | `slot_index` | `u8` | 固定 `0` |
| `2` | `2` | `slot_len` | `u16` LE | 固定 `108`（`0x006C`） |
| `4` | `1` | `kdf_alg_id` | `u8` | `1` = `Argon2id v0x13`（RFC 9106）。其他值 → `UNSUPPORTED`。 |
| `5` | `1` | `kdf_profile_id` | `u8` | `1` = `Standard`，`2` = `LowMemory`。其他值 → `UNSUPPORTED`。 |
| `6` | `2` | `slot_reserved` | `u16` LE | 必须为 `0`；非 `0` → `UNSUPPORTED`。 |
| `8` | `4` | `argon2_m_cost_kib` | `u32` LE | 须严格命中下方白名单；与 `kdf_profile_id` 不匹配 → `CORRUPT`。 |
| `12` | `4` | `argon2_t_cost` | `u32` LE | 须严格命中下方白名单；不匹配 → `CORRUPT`。 |
| `16` | `4` | `argon2_p_cost` | `u32` LE | 须严格命中下方白名单；不匹配 → `CORRUPT`。 |
| `20` | `16` | `kdf_salt` | `[u8; 16]` | 128 位 CSPRNG 随机盐。全零 `[0u8; 16]` → `CORRUPT`。 |
| `36` | `24` | `wrap_nonce` | `[u8; 24]` | 192 位 CSPRNG 随机 nonce。全零 `[0u8; 24]` → `CORRUPT`。 |
| `60` | `48` | `wrapped_dek` | `[u8; 48]` | `XChaCha20-Poly1305` 密文（32 B DEK 密文 `||` 16 B Poly1305 标签）。 |

#### Argon2id 参数白名单与内存预算规则
| `kdf_profile_id` | 档位名 | `argon2_m_cost_kib` | `argon2_t_cost` | `argon2_p_cost` | 使用策略与说明 |
|---:|---|---:|---:|---:|---|
| `1` | `Standard` | `65_536`（64 MiB） | `3` | `1` | 默认创建档。注：此为项目实测候选（`p=1`），不等同于 RFC 9106 §4 第二推荐组合（`p=4`），禁止混称。 |
| `2` | `LowMemory` | `19_456`（19 MiB） | `2` | `1` | 受限设备显式选择（参考 OWASP Argon2id 建议），创建前须向用户明示强度取舍。 |

- **预算硬约束**：普通设备 KDF 工作内存硬上限 `65_536 KiB`（64 MiB）；受限设备默认预算 `32_768 KiB`（32 MiB）。同一会话同时最多允许 **1 次** Argon2id 派生。
- **严禁静默降档**：读取已有副本时必须严格使用文件头认证契约规定的档位参数；若 `argon2_m_cost_kib > Budget.max_kdf_mem_kib`，必须在分配 KDF 工作内存前直接返回 `RESOURCE_LIMIT`，**严禁**静默降低成本参数、尝试弱档位或改写原文件。

#### 口令文本编码与边界规则（`S01` 跨端一致）
1. **原始 UTF-8 字节**：各端直接将用户输入的 Unicode 字符串按标准 UTF-8 编码为字节序列传入 Argon2id。
2. **禁止静默变换**：**严禁**自动裁剪首尾空格（ASCII `0x20` 或任何 Unicode 空白字符）；**严禁**自动执行 NFC / NFD / NFKC / NFKD 归一化或大小写折叠。
3. **长度边界**：
   - `MAX_PASSPHRASE_BYTES = 4_096` 字节（按 UTF-8 编码后字节长度计）。
   - `create` 时要求 `1 <= passphrase.len() <= 4_096`（空口令返 `INVALID_ARGUMENT`，超过 `4_096 B` 返 `RESOURCE_LIMIT`）。
   - `unlock` 时若 `passphrase.len() > 4_096` 直接返 `RESOURCE_LIMIT`（避免对超长输入执行 KDF DoS）；若 `passphrase.len() == 0` 直接返 `AUTH_FAILED`（不执行 Argon2id）。
4. **跨端向量要求**：中文、Emoji、首尾空格、NFC 与 NFD 等价差异均由 [VECTOR-PLAN.md](VECTOR-PLAN.md) 的 `TV-KDF-03*` 固定测试向量跨端校验。

#### 口令槽派生与加解密计算
1. **Argon2id 派生**：
   - 算法：`Argon2id`，版本 `0x13`（19），`secret = b""`，`associated_data = b""`，输出长度 `32 B`。
   - `argon2_raw_key[32] = Argon2id(password = passphrase_utf8, salt = kdf_salt[16], m = argon2_m_cost_kib, t = argon2_t_cost, p = argon2_p_cost, output_len = 32)`。
2. **HKDF-SHA256 包装密钥派生**：
   - `kek_pass[32] = HKDF-SHA256(ikm = argon2_raw_key, salt = snapshot_id[16], info = b"apate-v2/slot/passphrase-wrap/v1", L = 32)`。
   - 立即使用 `Zeroizing` 清零 `argon2_raw_key`。
3. **槽 AAD 构造（固定 176 字节）**：
   - `slot_aad = b"apate-v2/aad/slot/v1" (20 B) || fixed_header[0..96] (96 B) || slot_bytes[0..60] (60 B)`。
4. **包装 / 解包**：
   - 加密：`wrapped_dek[48] = XChaCha20-Poly1305.Seal(key = kek_pass, nonce = wrap_nonce[24], plaintext = dek[32], aad = slot_aad)`。
   - 解密：`dek[32] = XChaCha20-Poly1305.Open(key = kek_pass, nonce = wrap_nonce[24], ciphertext = wrapped_dek[48], aad = slot_aad)`；标签失败返回 `AUTH_FAILED`。
   - 立即清零 `kek_pass`。

### 4.3 槽类型 2：独立恢复密钥槽（`SLOT_TYPE_RECOVERY = 2`，可选，固定 80 字节）

| 槽内偏移 | 长度 (B) | 字段名 | 类型 | 约束 |
|---:|---:|---|---|---|
| `0` | `1` | `slot_type` | `u8` | 固定 `2` |
| `1` | `1` | `slot_index` | `u8` | 固定 `1` |
| `2` | `2` | `slot_len` | `u16` LE | 固定 `80`（`0x0050`） |
| `4` | `1` | `kdf_alg_id` | `u8` | `2` = `HKDF-SHA256`（`KDF_ALG_HKDF_SHA256 = 2`）。其他值 → `UNSUPPORTED`。 |
| `5` | `3` | `slot_reserved` | `[u8; 3]` | 必须全 `0`；非 `0` → `UNSUPPORTED`。 |
| `8` | `24` | `wrap_nonce` | `[u8; 24]` | 192 位 CSPRNG 随机 nonce。全零 `[0u8; 24]` → `CORRUPT`。 |
| `32` | `48` | `wrapped_dek` | `[u8; 48]` | `XChaCha20-Poly1305` 密文（32 B DEK 密文 `||` 16 B Poly1305 标签）。 |

#### 独立恢复密钥生成与用户可读表示
1. **密码学独立性**：`recovery_key` 为 32 字节（256 位）OS CSPRNG 随机值，**严禁**从口令、盐或 DEK 反向推导，**严禁**以明文写入 `.apate` 容器、日志或本地数据库；仅在创建完成时向用户展示一次并要求独立抄录/核对保存。
2. **校验和计算（24 位）**：
   - `checksum[3] = SHA-256(b"apate-v2/recovery-key-checksum/v1" || recovery_key[0..32])[0..3]`。
   - 拼接载荷 `raw_35 = recovery_key[0..32] || checksum[0..3]`（共 `35 B = 280 bits`，恰好为 `56 × 5 bits`，无任何填充位与 `=` 符）。
3. **无歧义 Base32 字符表（Crockford 32 字符，索引 `0..31`）**：
   - 字母表：`0123456789ABCDEFGHJKMNPQRSTVWXYZ`（排除易混淆的 `I`、`L`、`O` 与 `U`）。
   - 编码按大端位流（MSB-first）每 5 位映射 1 个字符（每 5 字节 = 8 字符，35 字节 = 56 字符）。
4. **规范展示格式**：
   - 前缀 `APV2-` 后接 14 组、每组 4 个大写字符，以连字符 `-` 分隔（共 74 个 ASCII 字符）：
   - 示例形态：`APV2-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`。
5. **输入解析规则**（仅适用于恢复密钥，与口令的“零规范化”严格区分）：
   - 剥离 ASCII 空格（`0x20`）、制表符（`0x09`）、回车换行（`0x0D`/`0x0A`）及连字符（`-`）。
   - 将 ASCII 小写字母 `a..z` 转为大写 `A..Z`。
   - **仅当清洗后长度为 `60` 且以 `"APV2"` 开头时**，剥离该 4 字符前缀得 `56` 字符；若清洗后长度恰好为 `56`（即使密钥编码自身以 `"APV2"` 开头），不剥离前缀直接进入解码；其他任意长度立即拒绝。
   - 容错映射易混录入字符：`O` → `0`、`I` → `1`、`L` → `1`；拒绝 `U` 及一切字母表外字符。
   - 56 字符解码得 35 字节后，校验后 3 字节与 `SHA-256(b"apate-v2/recovery-key-checksum/v1" || key[0..32])[0..3]` 逐字节一致。
   - 格式错误或校验和不符均在调用 AEAD 前即刻拒绝并返回 `AUTH_FAILED`（诊断元信息可附带非敏感错误子类，协助 UI 提示录入错误，严禁记录密钥字符）。

#### 恢复密钥槽派生与加解密计算
1. **HKDF-SHA256 包装密钥派生**：
   - `kek_rec[32] = HKDF-SHA256(ikm = recovery_key[32], salt = snapshot_id[16], info = b"apate-v2/slot/recovery-wrap/v1", L = 32)`。
2. **槽 AAD 构造（固定 148 字节）**：
   - `slot_aad = b"apate-v2/aad/slot/v1" (20 B) || fixed_header[0..96] (96 B) || slot_bytes[0..32] (32 B)`。
3. **包装 / 解包**：
   - 加密：`wrapped_dek[48] = XChaCha20-Poly1305.Seal(key = kek_rec, nonce = wrap_nonce[24], plaintext = dek[32], aad = slot_aad)`。
   - 解密：`dek[32] = XChaCha20-Poly1305.Open(key = kek_rec, nonce = wrap_nonce[24], ciphertext = wrapped_dek[48], aad = slot_aad)`；标签失败返回 `AUTH_FAILED`。
   - 若在仅含 1 个口令槽的归档上调用恢复密钥解锁，返回 `AUTH_FAILED`。
   - 立即清零 `kek_rec` 与 `recovery_key`。

---

## 5. HKDF-SHA256 与域分离上下文总表

本表列出 `0.1-candidate` 全部密码学域分离字符串（精确 ASCII 字节，无末尾 NUL），确保所有子密钥、校验和与 AAD 严格正交、永不跨用途复用：

| 用途 | 原语 | `ikm` / 输入 | `salt` | 精确 `info` / 域前缀字节串 | 输出 |
|---|---|---|---|---|---|
| 口令槽包装密钥 | HKDF-SHA256 | `argon2_raw_key[32]` | `snapshot_id[16]` | `b"apate-v2/slot/passphrase-wrap/v1"`（32 B） | `kek_pass[32]` |
| 恢复密钥槽包装密钥 | HKDF-SHA256 | `recovery_key[32]` | `snapshot_id[16]` | `b"apate-v2/slot/recovery-wrap/v1"`（30 B） | `kek_rec[32]` |
| 加密目录子密钥 | HKDF-SHA256 | `dek[32]` | `snapshot_id[16]` | `b"apate-v2/subkey/manifest/v1"`（27 B） | `manifest_key[32]` |
| 每对象数据流上下文 | HKDF-SHA256 | `dek[32]` | `snapshot_id[16]` | `b"apate-v2/subkey/object/v1" \|\| u64_le(object_id)`（33 B） | `object_key[32] \|\| object_nonce_prefix[16]`（48 B） |
| 恢复密钥可读校验和 | SHA-256 | `domain \|\| recovery_key[32]` | — | `b"apate-v2/recovery-key-checksum/v1"`（33 B） | 前 3 字节（24 bit） |
| 密钥槽 AEAD AAD | AAD 前缀 | — | — | `b"apate-v2/aad/slot/v1"`（20 B） | — |
| 加密目录 AEAD AAD | AAD 前缀 | — | — | `b"apate-v2/aad/manifest/v1"`（24 B） | — |
| 数据分块 AEAD AAD | AAD 前缀 | — | — | `b"apate-v2/aad/chunk/v1"`（21 B） | — |

> 说明：整体完整性结束认证通过每对象末块 `is_final = 1` 标志、目录中每对象的 `content_sha256`、`manifest_aad` 对 `header_sha256`（含全槽与 `archive_total_len`）的绑定以及 `verify_all` 全量逐块验证共同实现，无需单独的尾部明文 MAC 节。

---

## 6. 加密目录清单（Encrypted Manifest Region）

### 6.1 外层认证信封
加密目录区位于 `[manifest_offset .. manifest_offset + manifest_ciphertext_len)`：

| 相对偏移 | 长度 (B) | 字段名 | 说明 |
|---:|---:|---|---|
| `0` | `24` | `manifest_nonce` | 192 位 CSPRNG 随机 nonce。全零 `[0u8; 24]` → `CORRUPT`。 |
| `24` | `manifest_plain_len` | `manifest_ciphertext` | `manifest_plain` 的 XChaCha20 密文，其中 `manifest_plain_len = manifest_ciphertext_len - 40`。 |
| `24 + manifest_plain_len` | `16` | `manifest_tag` | Poly1305 认证标签。 |

- **子密钥**：`manifest_key[32] = HKDF-SHA256(ikm = dek, salt = snapshot_id, info = b"apate-v2/subkey/manifest/v1", L = 32)`。
- **目录 AAD（固定 64 字节）**：
  - `manifest_aad = b"apate-v2/aad/manifest/v1" (24 B) || header_sha256[32] (32 B) || u64_le(manifest_ciphertext_len) (8 B)`。
- **内存与解密约束**：读取前必须先检查 `manifest_ciphertext_len <= Budget.max_manifest_bytes`（否则返回 `RESOURCE_LIMIT`）。解密建议使用原地解密（`decrypt_in_place_detached`）并包裹在 `Zeroizing` 缓冲中；标签失败返回 `AUTH_FAILED` 并立即清零，**禁止**暴露任何未认证字节。

### 6.2 目录明文二进制编码（确定性小端二进制）
为消除 JSON/CBOR 在键序、浮点精度及数字宽窄编码上的跨端歧义，`0.1-candidate` 采用紧凑确定性 LE 二进制编码，由 48 字节 `ManifestHeader` 紧接 `entry_count` 条变长 `ManifestEntry` 组成，无任何填充与压缩。

#### 6.2.1 `ManifestHeader`（固定 48 字节）

| 相对偏移 | 长度 (B) | 字段名 | 类型 | 校验约束 |
|---:|---:|---|---|---|
| `0` | `4` | `manifest_magic` | `[u8; 4]` | `b"APMF"`（`41 50 4D 46`）。不符 → `CORRUPT`。 |
| `4` | `2` | `manifest_version` | `u16` LE | 固定 `1`。其他值 → `UNSUPPORTED`。 |
| `6` | `2` | `manifest_flags` | `u16` LE | 必须为 `0`。非 `0` → `UNSUPPORTED`。 |
| `8` | `8` | `created_unix_ms` | `i64` LE | 快照创建 UTC 毫秒时间戳；`0` 表示省略（隐私最小化可选）。 |
| `16` | `4` | `entry_count` | `u32` LE | 目录项总数（含目录、文件与缩略图）。硬上限 `MAX_MANIFEST_ENTRIES = 1_000_000`。超规范硬上限 → `CORRUPT`；超调用方 `Budget.max_manifest_entries` → `RESOURCE_LIMIT`。 |
| `20` | `4` | `reserved_0` | `u32` LE | 必须为 `0`；非 `0` → `CORRUPT`。 |
| `24` | `8` | `payload_region_offset` | `u64` LE | 必须与公开头部 `payload_region_offset` 完全相等；不符 → `CORRUPT`。 |
| `32` | `8` | `payload_region_len` | `u64` LE | 必须与公开头部 `payload_region_len` 完全相等；不符 → `CORRUPT`。 |
| `40` | `8` | `archive_total_len` | `u64` LE | 必须与公开头部 `archive_total_len` 完全相等；不符 → `CORRUPT`。 |

#### 6.2.2 `ManifestEntry`（每条 `104 + name_len + mime_len` 字节）

| 相对偏移 | 长度 (B) | 字段名 | 类型 | 校验约束 |
|---:|---:|---|---|---|
| `0` | `8` | `object_id` | `u64` LE | 必须 `>= 1`（`0` 保留表示根目录/无引用）；条目数组必须按 `object_id` **严格递增**（`entry[i].object_id < entry[i+1].object_id`），否则 → `CORRUPT`。 |
| `8` | `8` | `parent_id` | `u64` LE | 对 `DIR`/`FILE`：`0` 表示根目录，或指向已有 `DIR` 条目的 `object_id`。对 `THUMBNAIL`：必须指向所属 `FILE` 条目的 `object_id`。 |
| `16` | `1` | `kind` | `u8` | `1 = ENTRY_KIND_DIR`、`2 = ENTRY_KIND_FILE`、`3 = ENTRY_KIND_THUMBNAIL`。`0` → `CORRUPT`；`> 3` → `UNSUPPORTED`。 |
| `17` | `1` | `entry_flags` | `u8` | Bit 0 (`0x01`) = `HAS_MTIME`；Bit 1 (`0x02`) = `HAS_CAPTURE_TIME`；Bits 2..7 必须为 `0`（非 `0` → `UNSUPPORTED`）。 |
| `18` | `2` | `name_len` | `u16` LE | `name_utf8` 字节长。`DIR`/`FILE` 须为 `1..=255`；`THUMBNAIL` 必为 `0`。违背 → `CORRUPT`。 |
| `20` | `2` | `mime_len` | `u16` LE | `mime_utf8` 字节长。`DIR` 必须为 `0`（非 `0` → `CORRUPT`）；`FILE`/`THUMBNAIL` 范围 `0..=127`（`0` 表示省略，`> 127` → `CORRUPT`）。 |
| `22` | `2` | `entry_reserved` | `u16` LE | 必须为 `0`；非 `0` → `CORRUPT`。 |
| `24` | `8` | `plain_len` | `u64` LE | 明文原始字节数。`DIR` 必为 `0`；`FILE` 范围 `0..=MAX_OBJECT_PLAIN_LEN`；`THUMBNAIL` 规范范围 `1..=MAX_THUMBNAIL_BYTES`（4 MiB，`0` 或 `> 4 MiB` → `CORRUPT`；若在合法范围内但超调用方 `Budget.max_thumbnail_bytes`，仅在 `read_at` 读取该缩略图时返 `RESOURCE_LIMIT`，不阻断 `unlock` 或主文件导出）。 |
| `32` | `8` | `payload_offset` | `u64` LE | 对象密文在 `.apate` 中的绝对偏移。`DIR` 必为 `0`；`FILE`/`THUMBNAIL` 须落于受保护数据区内。 |
| `40` | `8` | `payload_encoded_len` | `u64` LE | 对象密文总字节数。`DIR` 必为 `0`；`FILE`/`THUMBNAIL` 必须精确等于 `plain_len + chunk_count * 16`（见 §7.1）。 |
| `48` | `8` | `thumbnail_object_id` | `u64` LE | 对 `FILE`：`0` 表示无缩略图，否则必须指向唯一对应 `THUMBNAIL` 条目（且双向 `parent_id` 匹配）。对 `DIR`/`THUMBNAIL` 必为 `0`。 |
| `56` | `8` | `mtime_unix_ms` | `i64` LE | 原始修改时间 UTC 毫秒；`HAS_MTIME == 0` 时写入与读取均必须为 `0`（非 `0` 视为 `CORRUPT`）。 |
| `64` | `8` | `capture_unix_ms` | `i64` LE | 媒体拍摄时间 UTC 毫秒（相册时间分组用，无拍摄时间归入“日期未知”）；`HAS_CAPTURE_TIME == 0` 时写入与读取均必须为 `0`（非 `0` 视为 `CORRUPT`）。 |
| `72` | `32` | `content_sha256` | `[u8; 32]` | 对 `DIR` 必为全零 `[0u8; 32]`；对 `FILE`/`THUMBNAIL` 为完整原始明文的 SHA-256（空文件 `plain_len == 0` 必为 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`）。 |
| `104` | `name_len` | `name_utf8` | `[u8; name_len]` | 单层合法 UTF-8 文件/目录名（见 §6.3 安全校验）。 |
| `104 + name_len` | `mime_len` | `mime_utf8` | `[u8; mime_len]` | 可选合法小写 ASCII MIME 字符串（如 `image/jpeg`、`video/mp4`）。读端仅允许字符集 `a..=z`、`0..=9`、`/`、`-`、`.`、`+`（拒收大写 `A..=Z`、空白与控制符；违背 → `CORRUPT`）。 |

### 6.3 目录安全与完整性校验规则（`unlock` 必检，`S03`）
目录解密后、返回 `SessionHandle` 之前，必须按以下优先级完成检查：**§6.2 规定的能力与版本检查（`manifest_version != 1`、`manifest_flags != 0`、`kind > 3`、`entry_flags` bits `2..7` 非零 → `UNSUPPORTED`）优先于本节结构与安全校验**；超出调用方预算（`entry_count > Budget.max_manifest_entries` 或深度超出 `Budget.max_dir_depth < 64`）返回 `RESOURCE_LIMIT`；其余本节任一校验失败均返回 `CORRUPT` 并立即销毁临时状态：

0. **反预分配 OOM 边界检查（分配条目容器前必检）**：在依据 `entry_count` 调用 `Vec::with_capacity` 等预分配之前，必须先验 `manifest_plain.len() >= 48` 且 `(manifest_plain.len() - 48) as u64 >= (entry_count as u64).checked_mul(104)`；不满足立即返回 `CORRUPT`，防止恶意短目录携带大 `entry_count` 诱发 OOM。
1. **零尾随字节**：读完 `entry_count` 条记录后，游标必须精确等于 `manifest_plain.len()`。
2. **树结构、无环与深度上限**：
   - 每个 `DIR` / `FILE` 的 `parent_id` 必须为 `0` 或指向已存在的 `DIR` 条目（不能指向自身、`FILE` 或 `THUMBNAIL`）。
   - **深度定义（含叶节点）**：位于根目录（`parent_id == 0`）下的直接条目（文件或一级目录）深度为 `1`；每嵌套一层父目录深度 `+1`。任意条目沿 `parent_id` 上溯至 `0` 的总步数（即其深度值）必须 `<= MAX_DIR_DEPTH (64)`（故最深允许 63 层嵌套目录 + 1 层叶文件，或 64 层嵌套空目录；环路或深度 `> 64` 返 `CORRUPT`；深度 `<= 64` 但超出调用方 `Budget.max_dir_depth` 返 `RESOURCE_LIMIT`）。
   - `THUMBNAIL` 条目与所属 `FILE` 条目构成严格一对一双向引用，禁止孤立缩略图或悬空引用。
3. **路径段安全规则**：
   - `name_utf8` 必须为合法 UTF-8，禁止包含 `/`（`0x2F`）、`\`（`0x5C`）、NUL（`0x00`）、ASCII C0 控制符（`0x01..=0x1F`）或 DEL（`0x7F`）。
   - 禁止等于 `"."` 或 `".."`。
   - 禁止绝对路径（由单层名称与不含 `/` 共同保证）。
   - 拼接后的规范相对路径（以 `/` 分隔）UTF-8 总长不得超过 `MAX_REL_PATH_BYTES = 4_096` 字节。
   - 同一 `parent_id` 下任意两个 `DIR`/`FILE` 条目的 `name_utf8` 原始 UTF-8 字节序列不得完全重复。
4. **软链接策略**：`0.1-candidate` 不定义软链接条目类型。创建扫描时严禁跟随外部软链接，须将软链接记为排除项（原因 `SYMLINK_NOT_SUPPORTED`）并在计划中明示。
5. **数据区严格划分检查**：
   - 收集所有 `FILE` 与 `THUMBNAIL` 条目，按 `payload_offset` 升序排列：
     - 若无任何数据对象，`payload_region_len` 必须为 `0`。
     - 若存在数据对象，首对象 `payload_offset` 必须等于 `payload_region_offset`；每个后续对象 `payload_offset` 必须等于前一对象的 `payload_offset + payload_encoded_len`；末对象终点必须精确等于 `payload_region_offset + payload_region_len`。
   - 由此确保零越界、零重叠、零未引用暗区。

### 6.4 跨平台导出文件名映射规则（`S03`）
归档内部无损保存原始 UTF-8 名称；导出至宿主文件系统前，导出规划器必须先计算确定性名称映射并在预览中列明（严禁静默覆盖已有文档）：
- **Windows 保留设备名**：大小写不敏感匹配 `CON`、`PRN`、`AUX`、`NUL`、`COM1`–`COM9`、`LPT1`–`LPT9`（含带扩展名形态如 `CON.txt`）→ 在基名前添加前缀 `_`（如 `_CON.txt`）。
- **目标平台非法字符**：在 Windows / Android SAF / FAT 等平台上，将 `< > : " | ? *` 替换为 `_`，移除/转义末尾空格与末尾句点 `.`（转为 `_`）。
- **大小写折叠 / Unicode 规范等价冲突**：在大小写不敏感或 NFC/NFD 归一化等价文件系统（macOS APFS、Windows NTFS、Android FUSE/SAF）上，按 `object_id` 升序保留首个条目原名，后续冲突项在扩展名前附加确定性后缀 ` (id-<object_id>)`。
- **路径过长**：当目标平台单段或总路径超出限制（如无长路径前缀的 Windows 260 字符限制）时，在预览中标注截断映射（保留扩展名并附加 `object_id` 消歧）或交由用户改选更短的目标根目录。
- **目标已存在文件**：默认绝不静默覆盖既有文件；在预览与导出报告中记录冲突并按显式策略（跳过 / 失败 / 带编号另存）执行。

---

## 7. 受保护数据区（Encrypted Payload Region）

### 7.1 分段规则与空文件唯一语义（`P1-05-AEAD-01`）
令 `C = header.chunk_size as u64`（默认 `65_536`），`TAG_LEN = 16`。每个 `FILE` 或 `THUMBNAIL` 对象在数据区内按 `chunk_index = 0, 1, ..., chunk_count - 1` 连续存放加密块：

- **块数公式（防溢出）**：
  - 当 `plain_len == 0`（**空文件**）：**`chunk_count = 1`**（**选定方案：带 1 个 0 字节明文的认证结束块**，以严格满足 `P1-05-AEAD-01`“空文件导出及全量验证必须认证结束记录”）。
  - 当 `plain_len > 0`：`chunk_count = ((plain_len - 1) / C) + 1`。
  - 单对象块数上限：`chunk_count <= MAX_CHUNKS_PER_OBJECT`（`16_777_216`，64 KiB 分段下支持单文件高达 1 TiB）。
- **每块明文长度与结束标记**：
  - 若 `plain_len == 0`：`chunk_index == 0`，`chunk_plain_len = 0`，`is_final = 1`，密文长 `0 B`，标签长 `16 B`，该块编码总长 **`16 B`**。
  - 若 `plain_len > 0` 且 `chunk_index + 1 < chunk_count`：`chunk_plain_len = C`，`is_final = 0`，该块编码总长 `C + 16`。
  - 若 `plain_len > 0` 且 `chunk_index + 1 == chunk_count`：`chunk_plain_len = plain_len - chunk_index * C`（范围 `1..=C`），`is_final = 1`，该块编码总长 `chunk_plain_len + 16`。
- **对象编码总长（全场景统一无特例）**：
  - `payload_encoded_len = plain_len + chunk_count * 16`（受检算术）。
- **第 `chunk_index` 块的容器绝对偏移与长度（$O(1)$ 随机定位）**：
  - `chunk_cipher_offset = entry.payload_offset + chunk_index * (C + 16)`（前 `chunk_index` 块均为满块 `C + 16` 字节）。
  - `chunk_cipher_len = chunk_plain_len + 16`。

> **与 `read_at(len=0)` 的清晰分界（`P1-05-AEAD-01`）**：空文件在磁盘上确实拥有 16 字节已认证结束块。调用 `read_at(object_id, offset, len=0)` 时，仅检查取消令牌、会话有效性、对象存在性与类型、边界 `offset <= plain_len`，返回空切片且**不读取任何数据块、不增加已验证覆盖**；而调用 `export` 导出该空文件或调用 `verify_all` 时，**必须**读取并验证该 16 字节 `is_final = 1` 认证结束块及 `content_sha256 == SHA-256(b"")`！

### 7.2 每对象子密钥与每块 Nonce 构造（防复用 + 零逐块 HKDF）
1. **每对象流级派生上下文（对象打开时计算 1 次，于会话 LRU 缓存中复用，`P1-05-AEAD-01`）**：
   - `okm[48] = HKDF-SHA256(ikm = dek[32], salt = snapshot_id[16], info = b"apate-v2/subkey/object/v1" || u64_le(object_id), L = 48)`。
   - `object_key[32] = okm[0..32]`（包裹于 `Zeroizing`）。
   - `object_nonce_prefix[16] = okm[32..48]`。
   - 立即清零 `okm`。
2. **每块 24 字节 XChaCha20-Poly1305 Nonce**：
   - `chunk_nonce[0..16] = object_nonce_prefix[0..16]`
   - `chunk_nonce[16..24] = u64_le(chunk_index)`
   - **唯一性保证**：跨快照由随机 `dek` 与 `snapshot_id` 隔离；同快照跨对象由严格唯一的 `object_id` 在 HKDF `info` 中隔离；同对象跨块由严格递增的 64 位 `chunk_index` 隔离。

### 7.3 每块 AAD 构造（固定 84 字节）

| 偏移 | 长度 (B) | 字段名 | 编码 |
|---:|---:|---|---|
| `0` | `21` | `domain` | `b"apate-v2/aad/chunk/v1"` |
| `21` | `8` | `magic` | `header.magic`（`b"APATEV2\x00"`） |
| `29` | `2` | `format_major` | `u16_le(header.format_major)` |
| `31` | `2` | `format_minor` | `u16_le(header.format_minor)` |
| `33` | `2` | `cipher_suite_id` | `u16_le(header.cipher_suite_id)` |
| `35` | `4` | `chunk_size` | `u32_le(header.chunk_size)` |
| `39` | `16` | `snapshot_id` | `header.snapshot_id[16]` |
| `55` | `8` | `object_id` | `u64_le(entry.object_id)` |
| `63` | `8` | `chunk_index` | `u64_le(chunk_index)` |
| `71` | `1` | `is_final` | `u8`（末块为 `1`，其余为 `0`） |
| `72` | `4` | `chunk_plain_len` | `u32_le(chunk_plain_len)` |
| `76` | `8` | `total_object_plain_len` | `u64_le(entry.plain_len)` |

**块密文格式**：`XChaCha20-Poly1305.Seal(key = object_key, nonce = chunk_nonce[24], plaintext = chunk_plain, aad = chunk_aad[84])`，输出为 `ciphertext[chunk_plain_len] || poly1305_tag[16]`。

**解密与防泄漏规则**：先读取完整 `chunk_plain_len + 16` 字节进入有界缓冲（不足即 `CORRUPT`），再验证 Poly1305 标签；**标签未通过前严禁向调用方缓冲或输出流写入任何明文字节**，失败时立即清零临时明文缓冲（`P1-05-IO-01`）并返回 `AUTH_FAILED`。

---

## 8. 完整结束条件与 `verify_all` 判据

仅当以下 **全部 6 项条件** 在一次独立重开或完整无跳过的遍历中全部通过，系统才允许报告 `VERIFIED_ALL`（整包完整验证通过）：

1. **容器总长与头部完整**：`actual_source_len == header.archive_total_len`（无尾部截断、无尾部附加字节），公开头所有结构约束与 `header_sha256` 通过。
2. **凭据槽认证通过**：使用有效凭据成功解包 32 B DEK，`slot_aad` 认证通过。
3. **加密目录认证与结构通过**：`manifest_aad`（含 `header_sha256`）认证通过，§6.3 所有树结构、无环、路径安全、唯一性与数据区严格无空洞划分校验全部通过。
4. **全部必需对象逐块认证通过**：遍历目录中**全部 `FILE` 与全部 `THUMBNAIL` 对象**，按顺序逐块读取并验证每一个块（`0..chunk_count`，包括空文件的 16 B `is_final = 1` 结束块）的 `XChaCha20-Poly1305` 标签。
5. **全部对象明文摘要一致**：对每个 `FILE` 与 `THUMBNAIL` 对象流式累加解密明文的 SHA-256，校验其精确等于目录中的 `entry.content_sha256`（若 AEAD 通过但 `content_sha256` 不符，返回 `CORRUPT`）。
6. **无中途取消或跳过**：全程未发生取消或错误跳过；若某缩略图损坏而全部文件完好，仍**不得**报告 `VERIFIED_ALL`（须准确汇报失败的缩略图 `object_id`，同时可单列全部文件项的独立校验结论）。

**严格禁止误报（`S02`）**：
- 仅完成 `unlock`（目录已认证）→ 状态为 `UNLOCKED_NOT_VERIFIED`，绝不宣称整包完整。
- 仅完成 `read_at` 或选择性 `export`（部分项已验证）→ 仅对已实际认证的范围记账，绝不推断未读块或其他文件完好。
- `create` 后目标存储无法独立回读 → 状态必须标记为 `WRITE_UNVERIFIED`，绝不把写入前内存计算的摘要伪充为目标回读结果。

---

## 9. 公开外观适配层（`ADR-05` MP4 顶层 `uuid` 规范）

> [!IMPORTANT]
> 独立 `.apate` 快照是基础保证格式。MP4 顶层 `uuid` 仅作为 `P1-07` 可选外部适配层候选，须在 `P1-07` 通过 `M01`（多播放器）与 `M02`（云盘原文件往返与转码）实测后按实测组合开放。

### 9.1 候选 UUID 与顶层盒布局（Big-Endian）
- **候选 16 字节 UUID**（`APATE_V2_CANDIDATE_UUID`，**`0.1-candidate` 专用候选值，未冻结**；刻意区别于 P1-04 实验探针 UUID `a7e10400-5031-4034-8000-617061746534`）：
  - 标准字符串形式：`41504154-4556-4230-8001-617061746532`
  - 精确 16 字节数组：`[0x41, 0x50, 0x41, 0x54, 0x45, 0x56, 0x42, 0x30, 0x80, 0x01, 0x61, 0x70, 0x61, 0x74, 0x65, 0x32]`

- **32 位 `size` 形态**（`24 + apate_len <= 0xFFFF_FFFF` 时默认写入）：
  - `[0..4]`：`box_size: u32` **BE** = `24 + apate_len`
  - `[4..8]`：`box_type` = `b"uuid"`（`75 75 69 64`）
  - `[8..24]`：`usertype` = `APATE_V2_CANDIDATE_UUID`（16 B）
  - `[24..24 + apate_len]`：原样 `.apate` 容器字节流（无任何改写）
- **64 位 `largesize` 形态**（`24 + apate_len > 0xFFFF_FFFF` 时必须使用；读取器对任意大小均须支持）：
  - `[0..4]`：`box_size: u32` **BE** = `1`
  - `[4..8]`：`box_type` = `b"uuid"`
  - `[8..16]`：`largesize: u64` **BE** = `32 + apate_len`（须 `>= 32`）
  - `[16..32]`：`usertype` = `APATE_V2_CANDIDATE_UUID`（16 B）
  - `[32..32 + apate_len]`：原样 `.apate` 容器字节流
- **禁止 `size == 0`（extend-to-EOF）**：
  - 写入侧：若源 MP4 含任意 `size == 0` 顶层盒，追加 `uuid` 会导致其被吞入前一盒体内，必须拒绝该外观并返回 `UNSUPPORTED`。
  - 读取侧：若匹配的 Apate `uuid` 盒自身声明 `size == 0`，一律返回 `CORRUPT`；若非 Apate 盒声明 `size == 0`（表示该盒延伸至 EOF，为最后一个顶层盒），扫描至此正常结束。

### 9.2 流式有界扫描、核心隔离与 5 态强制识别语义（`P1-05-MP4-01`）
- **全流式零整包入内存**：扫描器仅通过 `RandomReadAt` 逐盒读取 8–32 字节盒头并跳跃至下一盒偏移，绝不将 `mdat` 或整文件读入内存；支持分片 MP4（`fMP4`）中大量顶层 `moof`/`mdat` 盒，受 `Budget.max_mp4_top_level_boxes` 约束（默认 `65_536`，硬上限 `262_144`；超限返回 `RESOURCE_LIMIT`）。
- **畸形盒长确定性校验**：扫描每一顶层盒时必须依次验证：① 剩余字节 `< 8` → 盒帧截断；② `box_size in 2..=7` → 畸形盒长；③ `box_size == 1` 时剩余字节 `< 16` 或 `largesize < 16` → 畸形 64 位盒；④ `box_type == b"uuid"` 时有效盒长 `< 24`（32 位）或 `< 32`（64 位 `largesize`）→ 畸形 `uuid` 盒；⑤ `box_offset.checked_add(effective_box_size)` 溢出或 `> file_len` → 盒越界。凡已命中过 Apate `uuid` 或处于 `InspectMode::SafeV2Only` 时，上述任一畸形均**直接返回 `CORRUPT` 且严禁回退 V1**。
- **严格隔离核心读器**：定位到唯一匹配 Apate `uuid` 盒后（且须继续扫描后续全部顶层盒直至 EOF，确认无重复 Apate UUID 且后续盒帧无截断/越界），适配层仅向 `apate-core` 交付只读有界切片视图 `OffsetSliceReader(inner, box_payload_offset, box_payload_len)`。外层 MP4 偏移、外层文件名、轨道结构与播放器行为**均不参与**解锁密钥派生或 AAD 计算。
- **强制识别语义表**：

| 场景 | `apate-mp4` / Safe V2 结果 | 说明与防回退规则 |
|---|---|---|
| 合法 MP4（首盒为 `ftyp` 且盒帧至 EOF 完整），不含匹配 Apate UUID | `NO_APATE_PAYLOAD` | 普通 MP4 与被转码/重封装彻底剥离 `uuid` 的视频单凭当前文件不可区分，不得一律报损坏；若调用方另有独立证据预期其含载荷，则由上层单报“载荷缺失”。 |
| 仅含他厂 UUID 盒（如 XMP 等），或他厂 UUID 与唯一 Apate UUID 共存 | 忽略他厂 UUID，继续有界扫描 | 他厂 UUID 不影响匹配；扫描须扫至 EOF 以确认无重复 Apate UUID。 |
| 存在 `>= 2` 个匹配 Apate UUID 盒 | `CORRUPT` | 拒绝歧义，严禁任选其一，严禁回退 V1。 |
| 已识别 Apate UUID 盒，但其盒边界越界/截断、声明 `size==0`、内部无 `APATEV2\0` 魔数、头部损坏或 `archive_total_len != box_payload_len` | `CORRUPT` | 严禁回退 V1。 |
| 已识别 Apate UUID 盒，内部版本 / `required_features` / 套件不支持 | `UNSUPPORTED` | 严禁回退 V1。 |
| 已识别载荷 AEAD 认证失败 | `AUTH_FAILED` | 严禁交付未认证数据，严禁回退 V1。 |

### 9.3 统一分派器与 Legacy V1 共存边界（`ADR-02`）
- **`InspectMode::SafeV2Only` 模式**：仅识别独立 Safe V2 与 MP4-wrapped Safe V2，不探测 V1。若既非 `APATEV2\0` 又非 `ftyp` MP4 返回 `UNSUPPORTED(1)`；合法 MP4 含 0 个 Apate UUID 返回 `NO_APATE_PAYLOAD(13)`；MP4 盒帧畸形或重复/损坏 Apate UUID 返回 `CORRUPT(2)`。
- **`InspectMode::Auto` 模式**：处理任意未知文件时，按以下严格顺序分派：
  1. 若前 8 字节为 `b"APATEV2\x00"` → 锁死独立 Safe V2 路径（绝不探测 V1）。
  2. 若 `[4..8] == b"ftyp"` → 执行有界 MP4 顶层盒扫描：
     - 命中 1 个 Apate UUID 且后续盒帧至 EOF 完整 → 锁死 MP4-wrapped Safe V2 路径（绝不探测 V1）。
     - 命中 `>= 2` 个 Apate UUID，或已命中 1 个 Apate UUID 后其自身或后续任一顶层盒帧截断/越界/畸形 → 返回 `CORRUPT(2)`（绝不探测 V1）。
     - 未命中任何 Apate UUID：
       - 若 MP4 盒帧完整至 EOF：返回 `InspectResult::Mp4NoApatePayload`（对应公共状态 `NO_APATE_PAYLOAD(13)`；如同时满足 V1 仅结构匹配特征，仅设附带布尔 `legacy_v1_structure_hint = true`，绝不自动按 V1 还原）。
       - 若 MP4 盒帧在尾部断开且未曾命中任何 Apate UUID（典型特征：使用 MP4 面具封装的 Legacy V1 文件尾部为倒序载荷与 4 字节 `M`）：仅在此时允许转交 Legacy V1 探测（`KNOWN_MASK` 或 `STRUCTURE_ONLY`）。
  3. 其余输入：转交 Legacy V1 探测；均不匹配则返回 `UNSUPPORTED(1)`。

### 9.4 公开视频安全边界声明
- 公开 MP4 的音视频帧、字幕与容器元数据**没有任何密码学保密性或真实性保证**。
- 第三方可在不拥有口令/恢复密钥的情况下替换公开 MP4 外壳，或通过转码/重封装（如 `ffmpeg -c copy`）剥离 `uuid` 盒。
- 播放器成功播放公开视频**绝不代表**受保护载荷完好或存在。
- 更换公开面具时，允许在新目标中流式复制新公开 MP4 并在末尾原样写入完整未修改的 `.apate` 载荷，写入前阻断同源路径（`SAME_SOURCE_TARGET`），写出后独立回读验证后方可交付。

---

## 10. 公开泄露边界与全局资源硬上限表

### 10.1 未解锁即可见的公开信息（显式泄露边界）

| 信息项 | 未解锁是否可见 | 说明与隐私边界 |
|---|---|---|
| 外部文件名、目录位置、云盘账号访问时间 | 是（由 OS/存储服务决定） | 推荐使用中性外部文件名；内部原名始终加密隐藏。 |
| 容器总大小（`archive_total_len`）及密文总长近似值 | 是 | 公开头明文可见；未引入随机填充混淆体积。 |
| 是否为 Safe V2 候选格式（`magic`、版本号、能力位掩码、套件 ID） | 是 | 公开头明文可见；不承诺隐匿密文存在性。 |
| `snapshot_id`（16 B 随机值）、`chunk_size` | 是 | 随机不透明标识，不含用户数据；可用于跨副本比对是否为同一快照。 |
| 凭据槽数量（1 或 2）、是否启用恢复密钥槽、Argon2id 参数档位与盐 | 是 | 解锁所必需，用于预算预检与引导恢复路径。 |
| 加密目录总密文长度（`manifest_ciphertext_len`）与数据区总长度（`payload_region_len`） | 是 | 可粗略反映目录规模与数据总量，但不直接暴露精确文件件数、原名、目录层级或单文件长度。 |
| MP4 外观的公开画面、音轨、时长、编码元数据及 `uuid` 盒存在性 | 是（仅 MP4 封装） | 公开视频无任何保密性；任何 MP4 解析器均可识别存在顶层 `uuid` 盒。 |
| 内部原名、目录树、精确项数、文件类型、单文件大小、拍摄/修改时间、缩略图、明文内容 | **否（严格加密）** | 仅在 AEAD 认证通过后向已解锁会话可见。 |

### 10.2 全局资源硬上限与默认预算表

所有预算检查必须在分配目标内存或读取对应外部字节**之前**执行（`P1-05-IO-01`）：

| 参数常量 | 规范绝对硬上限 | 默认预算（标准端） | 受限设备预算 | 超限返回码 |
|---|---:|---:|---:|---|
| `MAX_HEADER_BYTES` | `65_536 B`（64 KiB） | `65_536 B` | `65_536 B` | `CORRUPT`（超规范硬上限）/ `RESOURCE_LIMIT`（超调用方预算） |
| `MAX_KEY_SLOTS` | `2`（`0.1-candidate`） | `2` | `2` | `CORRUPT`（`0`）/ `UNSUPPORTED`（`> 2`） |
| `MAX_PASSPHRASE_BYTES` | `4_096 B` | `4_096 B` | `4_096 B` | `RESOURCE_LIMIT` |
| `MAX_KDF_MEM_KIB` | `65_536 KiB`（64 MiB） | `65_536 KiB` | `32_768 KiB`（32 MiB） | `RESOURCE_LIMIT` |
| `MAX_CONCURRENT_KDF` | `1` / 会话 | `1` | `1` | `RESOURCE_LIMIT` |
| `MAX_CHUNK_SIZE` | `4_194_304 B`（4 MiB） | `4_194_304 B`（创建默认 `65_536 B`） | `262_144 B`（256 KiB） | `CORRUPT`（非法值）/ `RESOURCE_LIMIT`（超调用方预算） |
| `MIN_CHUNK_SIZE` | `16_384 B`（16 KiB） | `16_384 B` | `16_384 B` | `CORRUPT` |
| `MAX_MANIFEST_CIPHERTEXT_BYTES` | `67_108_864 B`（64 MiB） | `67_108_864 B` | `16_777_216 B`（16 MiB） | `CORRUPT`（超规范硬上限）/ `RESOURCE_LIMIT`（超调用方预算） |
| `MAX_MANIFEST_ENTRIES` | `1_000_000` | `1_000_000` | `100_000` | `CORRUPT`（超规范硬上限）/ `RESOURCE_LIMIT`（超调用方预算） |
| `MAX_DIR_DEPTH` | `64` 层 | `64` 层 | `64` 层 | `CORRUPT`（超规范硬上限）/ `RESOURCE_LIMIT`（超调用方预算） |
| `MAX_ENTRY_NAME_BYTES` | `255 B`（UTF-8） | `255 B` | `255 B` | `CORRUPT`（读取）/ `INVALID_PATH`（创建） |
| `MAX_REL_PATH_BYTES` | `4_096 B`（UTF-8） | `4_096 B` | `4_096 B` | `CORRUPT`（读取）/ `INVALID_PATH`（创建） |
| `MAX_THUMBNAIL_BYTES` | `4_194_304 B`（4 MiB） | `4_194_304 B` | `1_048_576 B`（1 MiB） | `CORRUPT`（超规范硬上限）/ `RESOURCE_LIMIT`（写入侧 `plan_create`/`create` 拦截；读取侧仅 `read_at(THUMBNAIL)` 拦截，不阻断 `unlock` 或主文件 `export`） |
| `MAX_CHUNKS_PER_OBJECT` | `16_777_216`（`2^24`） | `16_777_216` | `16_777_216` | `CORRUPT` |
| `MAX_OBJECT_PLAIN_LEN` | `min(MAX_CHUNKS_PER_OBJECT * chunk_size, MAX_ARCHIVE_TOTAL_LEN)`（64 KiB 分段下 `<= 1 TiB` 且总归档不超 `1 TiB`） | 同左 | 由平台/存储声明 | `CORRUPT`（超硬上限）/ `RESOURCE_LIMIT` |
| `MAX_ARCHIVE_TOTAL_LEN` | `1_099_511_627_776 B`（1 TiB） | `1 TiB` | 由平台/存储声明 | `CORRUPT`（超硬上限）/ `RESOURCE_LIMIT` |
| `MAX_MP4_TOP_LEVEL_BOXES` | `262_144` | `65_536` | `65_536` | `RESOURCE_LIMIT` |
| `MAX_OBJECT_KEY_CACHE_ENTRIES` | `256` | `64` | `16` | 自动 LRU 淘汰并清零（不报错） |
| `MAX_SINGLE_READ_AT_BYTES` | `16_777_216 B`（16 MiB） | `4_194_304 B`（4 MiB） | `1_048_576 B`（1 MiB） | `RESOURCE_LIMIT`（超调用方单次读预算） |
