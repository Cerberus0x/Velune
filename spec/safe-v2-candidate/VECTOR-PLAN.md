# Apate Safe V2 跨端测试向量计划（`0.1-candidate`）

> [!IMPORTANT]
> **性质与分工边界**：本文件为 `P1-05` 规范作者维护的**测试向量规范计划（`0.1-candidate`）**，供 DeepSeek Max 在互斥目录 `spec/safe-v2-vectors/` 编制独立向量清单（`manifest.json` / `README.md`），并供 `P1-06`–`P1-09` 实现后生成二进制黄金样本与跨端互操作验证。
>
> **严禁编造实测摘要**：本计划严格区分两阶段数据：
> - **Stage A（规范可推导预期，`P1-05` 完备确定）**：输入构造规则、精确字节偏移、分段数量、编码长度、预期状态与精确 `ApateErrorCode`、底层读取次数与零泄漏断言。独立复核者（如 Hydrogen Extra）仅凭 [SPEC.md](SPEC.md) 与 [INTERFACES.md](INTERFACES.md) 即可逐字节独立推导验证。
> - **Stage B（实测二进制黄金样本与密码学摘要，状态 `PLANNED_FOR_P1_06`）**：Argon2id/HKDF 输出、XChaCha20-Poly1305 密文与标签、完整 `.apate` / `.mp4` 黄金文件及其 SHA-256，必须由 `P1-06` / `P1-07` 正式实现运行后真实生成并经独立复跑核对，**本轮严禁预先猜测或填造任何密文/文件摘要**。

---

## 1. 测试向量确定性构造原则（仅限测试向量）

> [!CAUTION]
> 以下固定随机输入（固定 `snapshot_id`、`DEK`、`kdf_salt`、`wrap_nonce`、`manifest_nonce`、`recovery_key` 及合成载荷生成器）**严格仅限测试向量构造**。生产代码写入路径**必须**使用操作系统密码学安全随机源（OS CSPRNG），严禁引入确定性随机源或测试种子。

### 1.1 通用合成输入约定
1. **无私人材料**：全部测试输入均为合成字节与虚构名称，严禁包含真实私人文件、真实口令、真实密钥或私有路径。
2. **大合成明文确定性字节流（`SYNTH_STREAM(seed_u64, len)`）**：
   - 采用 64 位 SplitMix64（与 `P1-04` 相同算法，非密码学用途，仅用于跨端独立复算原始明文）：
     - 初始状态 `x = seed_u64`；每步 `x = x.wrapping_add(0x9E37_79B9_7F4A_7C15)`，`z = x`，`z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9)`，`z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB)`，`out = z ^ (z >> 31)`，按小端序取 8 字节（尾段不足 8 字节取低位前 `rem` 字节）。
3. **测试用固定非零随机材料模板**（非零以确保不触发规范对全零字段的 `CORRUPT` 拒绝）：
   - `TEST_SNAPSHOT_ID_A`：`01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10`（16 B）
   - `TEST_DEK_A`：`A0 A1 A2 A3 ... BF`（`0xA0..=0xBF`，32 B）
   - `TEST_SALT_A`：`11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11`（16 B）
   - `TEST_WRAP_NONCE_PASS_A`：`21 22 ... 38`（`0x21..=0x38`，24 B）
   - `TEST_WRAP_NONCE_REC_A`：`41 42 ... 58`（`0x41..=0x58`，24 B）
   - `TEST_MANIFEST_NONCE_A`：`61 62 ... 78`（`0x61..=0x78`，24 B）
   - `TEST_RECOVERY_KEY_A`：`00 01 02 03 ... 1F`（`0x00..=0x1F`，32 B）
4. **验证方式（防止自签）**：独立比对工具必须按原始明文与 `manifest.json` 独立计算每项长度、相对路径与 SHA-256，严禁仅信任被测实现返回的布尔值。

---

## 2. 向量目录与阶段覆盖总览

向量按 `docs/verification.md` 编号分组，共 7 组 **49 行确定性用例**（`TV-KDF` 6 行、`TV-S01` 3 行、`TV-S02` 14 行、`TV-S03` 5 行、`TV-S04` 6 行、`TV-D01/D02` 6 行、`TV-M01/M02/X01` 9 行，部分行含细分变体），完整覆盖 `G02`、`S01`–`S04`、`D01`–`D02`、`M01`–`M02`、`X01` 及全部 **10 项强制工程约束**。

| 组别 | 向量编号范围 | 覆盖验收项 | 覆盖强制约束 | 生成与实测归属 |
|---|---|---|---|---|
| 密钥派生与凭据编码 | `TV-KDF-01` – `TV-KDF-04` | `G02`, `S01` | `P1-05-IO-01`, `P1-05-CANCEL-01` | `P1-06`（`P1-08`/`P1-09` 互验） |
| 解锁、双槽、改名与预算 | `TV-S01-01` – `TV-S01-03` | `S01`, `X01` | `P1-05-IO-01` | `P1-06`（`P1-08`/`P1-09` 互验） |
| 篡改、损坏、版本与禁回退 | `TV-S02-01` – `TV-S02-14` | `S02` | `P1-05-IO-01` | `P1-06`（全端复跑） |
| 目录安全、空文件、冲突与导出 | `TV-S03-01` – `TV-S03-05` | `S03` | `P1-05-AEAD-01`, `P1-05-IO-01` | `P1-06`（`P1-08`/`P1-09` 互验） |
| 生命周期、取消、源变更与锁定 | `TV-S04-01` – `TV-S04-06` | `S04` | `P1-05-CANCEL-01`, `P1-05-IO-01`, `P1-05-JNI-01` | `P1-06`–`P1-09` |
| 分段边界、>4 GiB、随机读与跨端 | `TV-D01-01` – `TV-D01-05`, `TV-D02-01` | `D01`, `D02` | `P1-05-32BIT-01`, `P1-05-WASM-01`, `P1-05-AEAD-01`, `P1-05-JNI-01/02`, `P1-08-ELF-16KB`, `P1-05-SCOPE-01` | `P1-06`, `P1-08`, `P1-09` |
| MP4 `uuid` 外观与离线演练 | `TV-M01-01` – `TV-M01-07`, `TV-M02-01`, `TV-X01-01` | `M01`, `M02`, `X01` | `P1-05-MP4-01`, `P1-05-WASM-01`, `P1-05-SCOPE-01` | `P1-07`, `P1-09`, `P1-10` |

---

## 3. 逐向量精确规格（Stage A 规范推导 + Stage B 计划状态）

### 3.1 密钥派生与凭据编码组（`TV-KDF-*`）

| ID | 输入与构造 | Stage A 规范可推导预期 | Stage B 黄金输出状态 |
|---|---|---|---|
| `TV-KDF-01` | Passphrase UTF-8 `"apate-v2-test-passphrase"`（24 B），`kdf_salt = TEST_SALT_A`，`snapshot_id = TEST_SNAPSHOT_ID_A`，`Standard` 档（`m=65_536, t=3, p=1`） | 依次执行 Argon2id(v0x13) 得 32 B `argon2_raw_key`，再 `HKDF-SHA256(ikm, salt=snapshot_id, info="apate-v2/slot/passphrase-wrap/v1")` 得 32 B `kek_pass`；CLI/Android/WASM 四端（Native/Node/Chrome/Android）32 B 逐字节一致 | `PLANNED_FOR_P1_06`（登记 `argon2_raw_key` 与 `kek_pass` hex） |
| `TV-KDF-02` | 同 `TV-KDF-01`，`LowMemory` 档（`m=19_456, t=2, p=1`） | 在 `max_kdf_mem_kib = 32_768` 受限预算下成功派生；各端 32 B `kek_pass` 逐字节一致 | `PLANNED_FOR_P1_06` |
| `TV-KDF-03a` | 首尾空格口令 `"  中文密码 🔐  "`（UTF-8 原始字节，前后各 2 个 ASCII `0x20`，总长 21 B），`LowMemory` 档 | 创建成功；用完全相同原始字节解锁 `OK(0)`；去掉首尾空格的 `"中文密码 🔐"`（17 B）解锁必须返回 **`AUTH_FAILED(3)`**（禁止静默 `trim()`） | `PLANNED_FOR_P1_06` |
| `TV-KDF-03b` | NFC 口令 `"caf\u{00E9}"`（hex `63 61 66 C3 A9`，5 B）创建归档，使用 NFD 口令 `"cafe\u{0301}"`（hex `63 61 66 65 CC 81`，6 B）解锁 | 原 NFC 字节解锁 `OK(0)`；NFD 字节解锁必须返回 **`AUTH_FAILED(3)`**（禁止静默 NFC/NFD/NFKC 归一化） | `PLANNED_FOR_P1_06` |
| `TV-KDF-03c` | 超长边界口令：`4_096` 个 `'a'`（4,096 B）与 `4_097` 个 `'a'`（4,097 B） | `4_096 B` 创建与解锁均 `OK(0)`；`4_097 B` 在 `create` 与 `unlock` 中均在执行 Argon2id 前立即返回 **`RESOURCE_LIMIT(6)`**；空口令（0 B）在 `create` 返回 **`INVALID_ARGUMENT(17)`**、在 `unlock` 返回 **`AUTH_FAILED(3)`** | `PLANNED_FOR_P1_06` |
| `TV-KDF-04` | 恢复密钥 `TEST_RECOVERY_KEY_A`（32 B），`snapshot_id = TEST_SNAPSHOT_ID_A`；另测 56 字符无前缀输入恰以 `"APV2"` 开头的情形 | ① 规范编码为 `APV2-` + 14 组 × 4 字符 Crockford Base32（共 74 字符，含 24 位 `SHA-256("apate-v2/recovery-key-checksum/v1" \|\| key)[0..3]`）；② 去连字符、改小写、混入空格/换行及合法容错字符 `o/i/l`（还原为 `0/1/1`）均成功解码为精确 `TEST_RECOVERY_KEY_A`；仅清洗后长度 `== 60` 且以 `"APV2"` 开头时剥离前缀，长度 `== 56` 即使以 `"APV2"` 开头亦不误截断；③ 含非法字符 `U`、截短 1 字符或篡改任意 1 字符触发校验和失败 → **`AUTH_FAILED(3)`**；④ `HKDF-SHA256(ikm=key, salt=snapshot_id, info="apate-v2/slot/recovery-wrap/v1")` 得 32 B `kek_rec`，与口令槽完全独立 | `PLANNED_FOR_P1_06`（登记规范字符串与 `kek_rec` hex） |

---

### 3.2 解锁、双槽、外名无关与预算组（`TV-S01-*`）

#### 基准向量 `TV-S01-01`（双槽单文件最小完整快照 — 逐字节偏移推导示范）
- **输入**：
  - `slot_count = 2`：Slot 0 = Passphrase (`Standard`, `"apate-v2-test-passphrase"`, `TEST_SALT_A`, `TEST_WRAP_NONCE_PASS_A`)；Slot 1 = Recovery (`TEST_RECOVERY_KEY_A`, `TEST_WRAP_NONCE_REC_A`)。
  - `snapshot_id = TEST_SNAPSHOT_ID_A`，`DEK = TEST_DEK_A`，`chunk_size = 65_536`，`created_unix_ms = 1_766_448_000_000`。
  - 唯一目录项：`object_id = 1, parent_id = 0, kind = FILE (2), entry_flags = 0x01 (HAS_MTIME), name_utf8 = "hello.txt" (9 B), mime_utf8 = "text/plain" (10 B), mtime_unix_ms = 1_766_448_000_000, capture_unix_ms = 0, plain = b"Hello, Apate!" (13 B)`。
- **Stage A 精确推导偏移与长度（复核者可直接核算）**：
  - `Fixed Public Header`：`[0..128)`，长 `128 B`
  - `Slot 0 (Passphrase)`：`[128..236)`，长 `108 B`（`slot_aad` 长 `20 + 96 + 60 = 176 B`）
  - `Slot 1 (Recovery)`：`[236..316)`，长 `80 B`（`slot_aad` 长 `20 + 96 + 32 = 148 B`）
  - `header_total_len = 316`（`0x013C`）；`manifest_offset = 316`
  - `manifest_plain_len = 48 (ManifestHeader) + (104 + 9 + 10) = 171 B`
  - `manifest_ciphertext_len = 24 (nonce) + 171 + 16 (tag) = 211 B`（`manifest_aad` 长 `64 B`）
  - `payload_region_offset = 316 + 211 = 527`
  - `Object #1`：`plain_len = 13`，`chunk_count = 1`（`chunk_index = 0, is_final = 1, chunk_plain_len = 13`），`payload_offset = 527`，`payload_encoded_len = 13 + 16 = 29 B`
  - `payload_region_len = 29`
  - `archive_total_len = 527 + 29 = 556 B`
- **预期结果**：口令与恢复密钥各自独立解锁均返回 `OK(0)`；`list` 仅返回 `hello.txt`（13 B）；`verify_all` 返回 `VERIFIED_ALL`（`files_verified_count = 1`）。Stage B 状态：`PLANNED_FOR_P1_06`。

| ID | 构造说明 | Stage A 规范可推导预期 | Stage B 状态 |
|---|---|---|---|
| `TV-S01-02` | 将 `TV-S01-01`（556 B）外部重命名为 `"neutral-copy.dat"`（无 `.apate` 后缀） | `inspect` 仍识别为 `SafeV2Standalone`；解锁后内部原名仍精确恢复为 `"hello.txt"`，内容 13 B 一致 | `PLANNED_FOR_P1_06` |
| `TV-S01-03` | 在受限预算 `Budget { max_kdf_mem_kib: 32_768 }` 下打开 `TV-S01-01`（Standard 64 MiB） | ① `inspect` 返回 `OK(0)`，且 `exceeds_kdf_budget == true`、`has_recovery_slot == true`、`kdf_mem_kib == 65_536`；② `unlock(Passphrase)` 在分配 Argon2id 内存前返回 **`RESOURCE_LIMIT(6)`**（0 B KDF 分配）；③ `unlock(RecoveryKey)` 返回 `OK(0)` 并完整导出 `"hello.txt"` | `PLANNED_FOR_P1_06` |

---

### 3.3 完整性篡改、损坏、版本协商与禁回退组（`TV-S02-*`）

全部负例均在 `TV-S01-01` 或指定双块基准归档 `TV-S02-BASE-2CHUNK` 上做精确单点变异。
- **`TV-S02-BASE-2CHUNK` 精确推导布局**：1 槽 LowMemory（`header_total_len = 236`），`chunk_size = 65_536`，1 个文件 `object_id = 1, parent_id = 0, name_utf8 = "two_chunks.bin" (14 B), mime_utf8 = "" (0 B), plain_len = 131_072 B`（`SYNTH_STREAM(0x4150415445563201, 131_072)`，恰为 2 个满块）。推导：`manifest_plain_len = 48 + (104 + 14 + 0) = 166 B`；`manifest_ciphertext_len = 24 + 166 + 16 = 206 B`；`payload_region_offset = 236 + 206 = 442`；块 0 位于 `[442..65_994)`（65,552 B），块 1 位于 `[65_994..131_546)`（65,552 B）；`payload_region_len = 131_104 B`；`archive_total_len = 131_546 B`。

**核心不变量**：凡命中 `APATEV2\0` 魔数者，**绝不回退为 Legacy V1**，且失败块/失败目录交付 **0 字节未认证明文**。

| ID | 精确变异方式 | 预期 `inspect` | 预期 `unlock` / `read_at` / `verify_all` |
|---|---|---|---|
| `TV-S02-01` | `TV-S01-01` 字节不变，提交错误口令（末字符翻转） | `OK(0)` | `unlock(Passphrase)` → **`AUTH_FAILED(3)`**（不泄露内部详情、不回退 V1） |
| `TV-S02-02` | `TV-S01-01` 字节不变，提交格式与校验和均合法但密钥不同的恢复密钥；另测 1 槽归档提交恢复密钥 | `OK(0)` | `unlock(RecoveryKey)` → **`AUTH_FAILED(3)`** |
| `TV-S02-03` | 翻转 `TV-S01-01` 偏移 `24`（`optional_features` 最低位）**且不更新 `header_sha256`** | **`CORRUPT(2)`**（在 Argon2id 之前拦截） | 同左（0 次 KDF 执行） |
| `TV-S02-04` | 翻转 `TV-S01-01` 偏移 `24`（`optional_features` 最低位）**并重算 `header_sha256`** | `OK(0)`（未知可选位忽略） | `unlock` 在密钥槽 AEAD 阶段返回 **`AUTH_FAILED(3)`**（`slot_aad` 绑定 `fixed_header[0..96]`） |
| `TV-S02-05` | 翻转 `TV-S01-01` 偏移 `315`（未使用 Slot 1 的末字节）**并重算 `header_sha256`** | `OK(0)` | 使用 Slot 0（口令）解锁：Slot 0 解包 DEK 通过，随后目录 AEAD（`manifest_aad` 绑定含全槽的 `header_sha256`）失败并返回 **`AUTH_FAILED(3)`** |
| `TV-S02-06` | 翻转 `TV-S01-01` 偏移 `350`（`manifest_ciphertext` 内 1 bit） | `OK(0)` | `unlock` 目录 AEAD 失败 → **`AUTH_FAILED(3)`**，0 条目录项暴露 |
| `TV-S02-07` | 基于 `TV-S02-BASE-2CHUNK`，翻转块 1 内偏移 `66_004`（`payload_offset 442 + 65_552 + 10`）1 bit | `OK(0)` | `unlock` `OK`；`read_at` 仅读块 0 `OK`；`read_at` 触及块 1 → **`AUTH_FAILED(3)`**（输出哨兵零污染）；`verify_all` → **`AUTH_FAILED(3)`**（定位 `chunk_index = 1`） |
| `TV-S02-08` | 基于 `TV-S02-BASE-2CHUNK`，对调块 0（`[442..65_994)`，65,552 B）与块 1（`[65_994..131_546)`，65,552 B）密文 | `OK(0)` | 读取块 0 或块 1 及 `verify_all` 均返回 **`AUTH_FAILED(3)`**（`chunk_index` 与 `is_final` 绑定在 nonce 与 AAD 中） |
| `TV-S02-09` | 截断 `TV-S01-01` 末尾 1 字节（文件长 `555 B != archive_total_len 556 B`） | **`CORRUPT(2)`** | **`CORRUPT(2)`**（不回退 V1） |
| `TV-S02-10` | 在 `TV-S01-01` 末尾附加 1 字节 `0x00`（文件长 `557 B != 556 B`） | **`CORRUPT(2)`** | **`CORRUPT(2)`**（防尾部附加字节） |
| `TV-S02-11` | `TV-S01-01` 修改 `format_major = 1, format_minor = 0`（或 `format_minor = 99`） | **`UNSUPPORTED(1)`** | **`UNSUPPORTED(1)`**（严禁回退 V1） |
| `TV-S02-12` | `12a`：设 `required_features = 0x1` 并合法签名封装；`12b`：设 `optional_features = 0x8000_0000_0000_0000` 并合法封装 | `12a` → **`UNSUPPORTED(1)`**；`12b` → `OK(0)` | `12a` → **`UNSUPPORTED(1)`**；`12b` → 解锁与 `verify_all` 均 **`OK(0)`** |
| `TV-S02-13` | 使用合法 DEK 构造有效 AEAD 目录，分别注入结构畸形：`13a` `name = ".."`、`13b` `name = "a/b"`、`13c` 目录父子环（`dir1.parent=2, dir2.parent=1`）、`13d` 两对象 `payload_offset` 重叠、`13e` 数据区留 16 B 未引用空洞、`13f` `content_sha256` 翻转 1 bit、`13g` 短目录声明 `entry_count = 1_000_000`（反预分配 OOM） | `OK(0)` | `13a`–`13e` 与 `13g` 在 `unlock` 目录校验期全部返回 **`CORRUPT(2)`**（`13g` 零大额 `Vec` 预分配）；`13f` 在 `export` 与 `verify_all` 校验摘要期返回 **`CORRUPT(2)`** |
| `TV-S02-14` | 双文件归档（`file1.bin` 完好、`file2.bin` 密文篡改 1 bit）：先 `read_at(file1)`，再调 `verify_all` | `OK(0)` | `read_at(file1)` 返回 `OK`；`verify_all` 必须返回 **`AUTH_FAILED(3)`**（定位 `file2` 的 `object_id`），验证“局部浏览成功绝不推出整包完好” |

*(以上全部负例 Stage B 黄金样本状态均为 `PLANNED_FOR_P1_06`。)*

---

### 3.4 目录树、空文件、跨平台路径冲突与选择性导出组（`TV-S03-*`）

| ID | 构造与推导偏移 | Stage A 规范可推导预期 | Stage B 状态 |
|---|---|---|---|
| `TV-S03-01` | 1 槽 LowMemory（`header_total_len = 236`），含 2 项：`id=1 DIR "empty_dir"`（`113 B`）+ `id=2 FILE "empty.bin"`（`plain_len = 0`，`113 B`，`content_sha256 = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`）。<br>推导：`manifest_plain_len = 48 + 113 + 113 = 274`；`manifest_ciphertext_len = 24 + 274 + 16 = 314`；`payload_region_offset = 550`；`id=2` 占 `16 B`（1 块 `is_final=1, chunk_plain_len=0`）；`archive_total_len = 566 B`。另制变体 `TV-S03-01b`：翻转偏移 `558`（16 B 结束块标签内）1 bit | ① `read_at(id=2, offset=0, len=0)` → `OK(0)`，**0 次底层数据读**（`P1-05-AEAD-01`）；② `read_at(id=2, offset=1, len=0)` → **`OUT_OF_BOUNDS(4)`**；③ `read_at(id=1, 0, 0)`（对目录）→ **`INVALID_PATH(15)`**；④ `export` 完整重建空目录 `"empty_dir"` 与 0 字节文件 `"empty.bin"`；⑤ 变体 `TV-S03-01b`：`read_at(id=2, 0, 0)` 仍返 `OK(0)`（不增认证覆盖），但 `export(id=2)` 与 `verify_all` 均必须返回 **`AUTH_FAILED(3)`**，且目标目录不创建 `"empty.bin"`！ | `PLANNED_FOR_P1_06` |
| `TV-S03-02` | 多文件归档包含：`CON.txt`、`NUL`、`a:b*c?.txt`、同级 `Photo.JPG`（id=4）与 `photo.jpg`（id=5）、同级 NFC `caf\u{00E9}.txt`（id=6）与 NFD `cafe\u{0301}.txt`（id=7）、10 层嵌套总长 280 字节路径 | ① `unlock` 全部通过（归档内部允许大小写/Unicode 不同字节名无损保存）；② `plan_export` 针对 Windows/macOS/Android SAF 产出确定性 `name_mappings`（如 `_CON.txt`、`photo (id-5).jpg` 等），零覆写；③ 导出目标若已有同名文件，默认不覆盖并明确记录冲突 | `PLANNED_FOR_P1_06` |
| `TV-S03-03` | 5 文件归档，仅选择导出 `object_id = 3` 单项 | `ExportReport.scope == PartialSelection`，`succeeded_items.len() == 1`，`unverified_remaining_count == 4`，不宣称整包完整 | `PLANNED_FOR_P1_06` |
| `TV-S03-04` | 创建源目录含指向外部文件的软链接 `escape_link -> /etc/hosts`（合成测试环境下指向临时目录外合成文件） | `plan_create` 不跟随软链接，将其记入 `excluded_items`（`SYMLINK_NOT_SUPPORTED`），生成归档中不包含目标文件内容 | `PLANNED_FOR_P1_06` |
| `TV-S03-05` | 含 1 照片 `FILE`（id=1）及关联 `THUMBNAIL`（id=2，`parent_id=1`, `id=1.thumbnail_object_id=2`, `plain_len=1024 B`）；变体 `TV-S03-05b` 篡改缩略图 1 bit；变体 `TV-S03-05c` 缩略图 `plain_len = 2_097_152 B`（2 MiB）并在受限预算 `max_thumbnail_bytes = 1_048_576`（1 MiB）下打开 | ① `list` 仅返 1 条 `FILE`（附 `thumbnail.object_id = 2`），不把缩略图当独立文件；② `export` 仅导出原照片；③ `TV-S03-05b`：`read_at(id=2)` 返 `AUTH_FAILED(3)`，但 `export(id=1)` 原照片仍成功，且 `verify_all` 必须报告 `Failed`（指出 `object_id = 2, kind = THUMBNAIL`）；④ `TV-S03-05c`：`unlock` 与 `export(id=1)` 均 `OK(0)`，仅 `read_at(id=2)` 返回 **`RESOURCE_LIMIT(6)`** | `PLANNED_FOR_P1_06` |

---

### 3.5 生命周期、取消、源变更与锁定组（`TV-S04-*`）

| ID | 场景与触发方式 | Stage A 规范可推导预期 | 绑定约束 |
|---|---|---|---|
| `TV-S04-01` | 使用计数型 `CountingRandomReadAt` 桩与预触发 `CancelToken`（`token.cancel()` 在调用前执行），分别调用 `inspect`、`unlock`、`list`、`read_at`、`export`、`verify_all`、`create` | **全部返回 `CANCELLED(5)`**，且统计桩严格满足 **`read_calls == 0 && bytes_read == 0 && bytes_written == 0`** | `P1-05-CANCEL-01`（含 R2 补强） |
| `TV-S04-02` | 多块文件导出至第 1 块后触发取消（或注入磁盘满 `RESOURCE_LIMIT` / 块 1 `AUTH_FAILED`） | 立即中止输出；返回 `CANCELLED(5)` / `RESOURCE_LIMIT(6)` / `AUTH_FAILED(3)`；未完成临时目标文件已被删除（`CleanupReport.target_deleted == true`）；目录内既有无关文件零改动 | `P1-05-IO-01`, `P1-05-CANCEL-01` |
| `TV-S04-03` | `create` 流式读取源文件中途修改源文件长度或内容（测试桩在读第 2 块时变更长度/字节） | 立即中止并返回 **`SOURCE_CHANGED(12)`**；未完成临时归档被清理，源文件保持不变 | `S04`, `P1-05-IO-01` |
| `TV-S04-04` | `plan_create` 与 `create` 将输出目标设为与某输入源文件同一实体（含同 inode 硬链接/相对路径别称） | 写入打开前即返回 **`SAME_SOURCE_TARGET(14)`**，源文件字节与 mtime 零改动 | `S04`, `P1-05-MP4-01` |
| `TV-S04-05` | 使用 `supports_readback = false` 的只写顺序目标桩执行 `create` | 写出完成后返回 `verification_status == WriteUnverified`（不返回 `VerifiedAll`），显式告知“已写出，尚未完整验证” | `S04` |
| `TV-S04-06` | 会话锁定与并发销毁压力：① 正常 `lock` 后调 `list`/`read_at`/`export`；② 重复 `lock` 3 次；③ 多线程并发 `read_at` 与 `lock`/`destroy` 竞争；④ Android JNI 回调主动抛出 Java 异常；⑤ Web 取消运行中 64 MiB Argon2id 短命 Worker | ① 锁定后所有读取返 **`SESSION_LOCKED(16)`**；② 重复 `lock` 幂等返 `OK(0)`；③ 并发测试 0 崩溃/0 UAF；④ JNI 清理异常返 `IO(7)` 不崩溃；⑤ Web `terminate()` 后迟到消息被丢弃、不会复活会话 | `P1-05-JNI-01`, `P1-05-CANCEL-01` |

---

### 3.6 分段边界、>4 GiB 稀疏偏移、随机读与跨端互操作组（`TV-D01-*`、`TV-D02-*`）

| ID | 构造与精确推导 | Stage A 规范可推导预期 | 绑定约束 |
|---|---|---|---|
| `TV-D01-01` | `chunk_size = 65_536`，单归档内 7 个合成文件（`SYNTH_STREAM`），明文长度覆盖全分段边界：`0 B`（1 块 / `16 B`）、`1 B`（1 块 / `17 B`）、`65_535 B`（1 块 / `65_551 B`）、`65_536 B`（1 块 / `65_552 B`）、`65_537 B`（2 块 / `65_569 B`）、`131_072 B`（2 块 / `131_104 B`）、`131_073 B`（3 块 / `131_121 B`） | `payload_region_len = 16+17+65551+65552+65569+131104+131121 = 458_930 B`。跨块 `read_at(id=7, offset=65_500, len=100)` 精确读块 0 与块 1 并返回与原件逐字节一致的 100 B；末字节读 `read_at(id=7, offset=131_072, len=1)` 仅读块 2（`17 B`） | `D01` |
| `TV-D01-02` | 多对象归档：前 2 对象各 1 MiB，第 3 对象为 `16 MiB`（`16_777_216 B`，256 块 × 64 KiB，`payload_encoded_len = 16_781_312 B`）。解锁后仅对第 3 对象末尾 `65_536 B` 调 `read_at` | 仅读取第 3 对象第 255 块（精确 **`65_552 B`**，1 次数据读），**不解密前 2 对象及前 255 块**，返回明文与预期 SHA-256 一致 | `D01` |
| `TV-D01-03` | 逻辑 `> 4 GiB` 稀疏/虚拟窗口容器（1 槽 LowMemory `header_total_len = 236`，`chunk_size = 65_536`，3 个 `FILE` 条目 `mime_len = 0`）：<br>推导：`manifest_plain_len = 48 + 118 + 121 + 118 = 405 B`，`manifest_ciphertext_len = 445 B`，`payload_region_offset = 681`。<br>• `id=1` 填充对象 `"sparse_pad.bin"`（14 B）：`plain_len = 4_293_914_199 B`（`65_520` 块：`65_519×65_536 + 61_015`），`payload_encoded_len = 4_294_962_519 B`，占 `[681 .. 4_294_963_200)`（稀疏空洞无需物理占盘）；<br>• `id=2` 对象 A `"straddle_4gib.bin"`（17 B）：`payload_offset = 4_294_963_200`（`4 GiB - 4_096`），`plain_len = 8_192 B`（1 块），`payload_encoded_len = 8_208 B`，占 `[4_294_963_200 .. 4_294_971_408)`（真实跨越 `4 GiB = 4_294_967_296`）；<br>• `id=3` 对象 B `"after_4gib.bin"`（14 B）：`payload_offset = 4_294_971_408`（`> 4 GiB`），`plain_len = 4_096 B`（1 块），`payload_encoded_len = 4_112 B`，占 `[4_294_971_408 .. 4_294_975_520)`。<br>总计：`payload_region_len = 4_294_974_839 B`，`archive_total_len = 4_294_975_520 B`（严格无间隙无重叠满足 `SPEC.md §6.3` 第 5 条） | 64 位与 32 位目标（含 `wasm32` 与 `armeabi-v7a`）对对象 A 与对象 B 精确 `read_at` 并认证通过；32 位地址回绕至 0 的错误窗口必须失败返回 **`AUTH_FAILED(3)`**；`offset = u64::MAX - 8, len = 16` 必须返 **`OUT_OF_BOUNDS(4)`** | `D01`, `P1-05-32BIT-01` |
| `TV-D01-04` | WASM JS 包装层边界矩阵：传入 `offset` / `len` 为 `-1n`、`0n`、`4294967295n`、`4294967296n`、`9007199254740991n`（`2^53-1`）、`9007199254740992n`（`2^53`）、`18446744073709551615n`（`u64::MAX`）、`18446744073709551616n`（`2^64`）与普通 `Number`；另测 JS `readAt` 回调主动 `throw new Error("boom")` | `-1n`、`2^64` 必须在进入 WASM 前被 JS 包装层拦截返回 **`OUT_OF_BOUNDS(4)`**（零 `BigInt.asUintN` 静默回绕）；非法类型返回 **`INVALID_ARGUMENT(17)`**；JS 回调异常必须传播为结构化 **`IO(7)`**（不吞异常） | `P1-05-WASM-01` |
| `TV-D01-05` | 单已解锁 `Session` 上对同一 16 MiB 对象（256 块）顺序及多线程并行读取 | 并行返回逐字节一致明文；统计桩证明同对象 256 块仅执行 **1 次**对象级 HKDF 派生（命中 LRU 流上下文缓存，`P1-05-AEAD-01`） | `D01`, `P1-05-AEAD-01` |
| `TV-D02-01` | 跨端互操作与 JNI/16 KiB 专项验证：<br>1. `P1-06`：`apate-cli` 生成全套黄金样本并自验；<br>2. `P1-08`：Android JNI 读取 `P1-06` 样本 + Android 创建样本交 `apate-cli` 验证；核验回调路径 256 块解密总回调次数 `== 256`（密文缓冲 `>= 65_552 B`，0 次头部重读，ART 堆零线性膨胀）；核验 `.so` `PT_LOAD` 16 KiB 对齐 + APK `zipalign -P 16` + 16 KiB 页模拟器实际加载解密；<br>3. `P1-09`：离线 WASM 读取 `P1-06` 与 `P1-08` 样本（跨端交叉矩阵，未实现端明确标 `NOT_RUN`） | 所有已声明组合恢复目录树与原始清单 SHA-256 逐项一致；`P1-05-JNI-02`、`P1-08-ELF-16KB`、`P1-05-SCOPE-01` 全通过 | `D02`, `P1-05-JNI-02`, `P1-08-ELF-16KB`, `P1-05-SCOPE-01` |

---

### 3.7 MP4 `uuid` 外观适配与离线恢复演练组（`TV-M01-*`、`TV-M02-*`、`TV-X01-*`）

合成基础公开 MP4 沿用无版权合成视频（如 3 s 320×240 H.264/AAC，尾部 `moov` 布局设为 `L_mp4` 字节，例 `55_557 B`），封装载荷采用 `TV-S01-01`（`556 B`）：

| ID | 构造与推导偏移 | Stage A 规范可推导预期 | 绑定约束 |
|---|---|---|---|
| `TV-M01-01` | 尾部 `moov` MP4（`L_mp4` B）+ 32 位 `uuid` 盒（UUID = `41504154-4556-4230-8001-617061746532`，头 24 B + 载荷 556 B = `580 B`，总长 `L_mp4 + 580`；`box_payload_offset = L_mp4 + 24, box_payload_len = 556`） | 公开播放（系统播放器/VLC/QuickTime/浏览器，逐端分记）`PASS`；私密识别 `SafeV2Mp4Wrapped` + 解锁 + `verify_all` `PASS`（两项分开记账） | `M01`, `P1-05-MP4-01` |
| `TV-M01-02` | `faststart`（`moov` 在 `mdat` 前）MP4 + 32 位 `uuid` 盒承载 `TV-S01-01` | 公开播放 `PASS` 且私密恢复 `PASS`；改外名复制后同样 `PASS` | `M01` |
| `TV-M01-03` | `faststart` MP4 + 64 位 `largesize` `uuid` 盒（头 32 B：`size=1, largesize=588`，`box_payload_offset = L_mp4 + 32, box_payload_len = 556`，总长 `L_mp4 + 588`） | `inspect` 报告 `used_largesize == true`，公开播放与私密恢复均 `PASS` | `M01` |
| `TV-M01-04` | `4a`：分片 `fMP4`（含 `>= 1_000` 个顶层 `moof`/`mdat` 盒）+ Apate `uuid`；`4b`：合成含 `65_537` 个合法 8 字节 `free` 盒的 MP4（超出默认预算 `65_536`） | `4a` 正常流式识别并恢复 `PASS`（峰值内存不随 MP4 总长增长）；`4b` 返回 **`RESOURCE_LIMIT(6)`** | `M01`, `P1-05-MP4-01` |
| `TV-M01-05` | `5a`：纯普通 MP4（无任何 UUID）；`5b`：仅含他厂 UUID（如 Adobe XMP `be7acfcb-97a9-42e8-9c71-999491e3afac`）的 MP4；`5c`：先含 1 个他厂 UUID 再含 1 个 Apate UUID 的 MP4 | `5a` 与 `5b` 均返回 **`NO_APATE_PAYLOAD(13)`**（绝不误报 `CORRUPT`）；`5c` 忽略他厂 UUID 并成功恢复 Apate 载荷 | `M01`, `P1-05-MP4-01` |
| `TV-M01-06` | `6a`：重复 2 个 Apate UUID 盒；`6b`：Apate UUID 盒内载荷改为非法字节（非 `APATEV2\0`）或截断 1 字节；`6c`：Apate UUID 盒声明 `size == 0`；`6d`：写入侧给定含 `size == 0` 盒的源 MP4；`6e`：写入侧输出路径与源 MP4 相同；`6f`：合法 Apate UUID 盒之后紧跟截断的 5 字节尾部盒 | `6a`/`6b`/`6c`/`6f` 全部返回 **`CORRUPT(2)`**（严禁回退 V1）；`6d` 返回 **`UNSUPPORTED(1)`**；`6e` 写入前阻断并返回 **`SAME_SOURCE_TARGET(14)`** | `M01`, `P1-05-MP4-01` |
| `TV-M01-07` | 对 `TV-M01-01` 执行 `ffmpeg -c copy` 无损重封装与 `libx264/aac` 全重编码 | 公开播放仍可 `PASS`，但私密探测必须返回 **`NO_APATE_PAYLOAD(13)`**（若上层携原期望清单则明确报载荷丢失），严禁从播放成功推断私密完好 | `M01`, `M02` |
| `TV-M02-01` | 获授权云盘原文件上传/下载往返及服务端预览/转码下载对照（使用可公开合成素材，P1-07 授权后执行） | 逐服务、逐客户端、逐日期分别记录原始字节 SHA-256 比对结果；原文件完整保留者私密恢复 `PASS`，经转码/重封装剥离者准确报 `NO_APATE_PAYLOAD` / `CORRUPT` | `M02`, `P1-05-SCOPE-01` |
| `TV-X01-01` | 全新干净环境（无原设备、无账号、无数据库、无原面具、完全断网）：仅携 `TV-S01-01`（或跨端合成多目录样本）+ 离线 `apate-cli` / 离线内嵌 `initSync` Web 单包 + 单一凭据（分口令、恢复密钥两条路径独立演练） | 断网冷启 0 外部网络请求（`P1-05-WASM-01`），分别完成选择性导出、整包导出与 `verify_all`，独立哈希比对全部 `PASS` | `X01`, `W01`, `P1-05-WASM-01` |

---

## 4. `spec/safe-v2-vectors/` 独立清单交接契约（供 DeepSeek Max 编制）

DeepSeek Max 在互斥目录 `spec/safe-v2-vectors/` 维护 `manifest.json` 与 `README.md` 时，须遵守以下机器可读索引契约：

1. **禁止篡改规范**：所有常量（魔数、版本、偏移公式、UUID、HKDF `info`、错误码 `0..=17`）严格以 `spec/safe-v2-candidate/` 为唯一来源，不得另定替代值。
2. **`manifest.json` 必备顶层字段**：
   - `schema_version`: `1`
   - `spec_version`: `"0.1-candidate"`
   - `frozen`: `false`
   - `generated_stage`: `"P1-05-PLANNED"`（待 P1-06 真实生成二进制样本后方可升级为 `"P1-06-GENERATED"`）
   - `vectors`: 数组，每项包含 `id`、`group`、`verification_ids`、`constraint_ids`、`status`（P1-05 阶段固定为 `"PLANNED_FOR_P1_06"` 或 `"PLANNED_FOR_P1_07"` 等，**不得填造假密文/假 SHA-256**）、`inputs`、`expected_layout`（Stage A 可推导数值）、`expected_result`（精确 `error_code` / `error_name` / 读次数约束）、`golden_artifacts`（P1-05 阶段置 `null`）。
3. **验证闭环**：P1-05 复核阶段由 Hydrogen Extra 独立核对 `VECTOR-PLAN.md`、`SPEC.md`、`INTERFACES.md` 与 `spec/safe-v2-vectors/manifest.json` 之间的偏移、长度、错误码与 10 项约束映射 100% 一致；P1-06 落地后由实现生成真实黄金样本，再由独立复核者重算并比对摘要。

---

## 5. 十项强制约束 → 测试向量可观测追溯矩阵

| 约束编号 | 绑定测试向量 | 可观测验收指标 |
|---|---|---|
| `P1-05-JNI-01` | `TV-S04-06`, `TV-D02-01` | 并发 `read_at`/`lock`/`destroy` 0 UAF；重复释放返 `OK`；失效句柄返 `SESSION_LOCKED(16)`；JNI 回调抛错经 `exception_clear` 转 `IO(7)` |
| `P1-05-32BIT-01` | `TV-D01-03` | `wasm32` / 32 位目标跨 `2^32` 偏移精确读取，`u64` 内先 `.min()` 后转 `usize` 无回绕 |
| `P1-05-WASM-01` | `TV-D01-04`, `TV-X01-01` | `-1n` / `2^64` 拦截为 `OUT_OF_BOUNDS(4)`；JS 回调异常不吞；离线 `initSync` 断网冷启 0 次 `fetch` |
| `P1-05-IO-01` | `TV-S01-03`, `TV-S02-07`, `TV-S04-02` | 读前预算拦截返 `RESOURCE_LIMIT(6)`；失败明文哨兵零污染；中止导出立即删临时文件并回报 `CleanupReport` |
| `P1-05-CANCEL-01` | `TV-S04-01`, `TV-S04-06` | 预取消 `read_calls == 0 && bytes_read == 0 && bytes_written == 0`；浏览器短命 Worker `terminate()` 立即中止并丢弃迟到消息 |
| `P1-05-MP4-01` | `TV-M01-04`–`07` | 同源阻断 `SAME_SOURCE_TARGET(14)`；流式零整包入内存；`fMP4` 通过、超 `65_536` 盒返 `RESOURCE_LIMIT(6)`；区分 `NO_APATE_PAYLOAD(13)` 与 `CORRUPT(2)` |
| `P1-05-SCOPE-01` | `TV-D02-01`, `TV-M02-01` | 所有实测报告按真实设备/浏览器/页大小/尺寸分栏，明示未测 `NOT_RUN`，零外推 |
| `P1-08-ELF-16KB` | `TV-D02-01` | `llvm-readelf -l` `Align >= 0x4000` + `zipalign -P 16 -c` + 16 KiB 页模拟器加载解密三项同 `PASS` |
| `P1-05-AEAD-01` | `TV-S03-01`, `TV-D01-05` | `read_at(len=0)` 0 读且不增覆盖；空文件 16 B 结束块在 `export`/`verify_all` 必验；同对象 256 块仅 1 次 HKDF |
| `P1-05-JNI-02` | `TV-D02-01` | JNI 复用 `>= 65_552 B` 密文缓冲与缓存头；256 块回调总读数 `== 256`（0 头部重读、0 标签拆分重读、ART 堆无线性膨胀） |
