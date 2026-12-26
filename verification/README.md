# Velune 1.0 复验

## 标准文件后缀

新建标准文件默认使用 .velune。旧 .apate 文件仍按内容打开，七种封面的后缀不变。先构建两端并在隔离模拟器安装调试包与测试包。把 CLI 指向当前可执行文件，OLD_CLI 指向改名前的版本，SITE_CLIENT 指向独立官网的 dist/client，VELUNE_AVD 填入隔离模拟器名称。在产品根目录执行 `node verification/velune-suffix.cjs`。只使用脚本生成的数据。脚本通过本机回环地址和断网 HTML 分别检查下载名，核对 Android、网页、离线版、CLI 与旧版输出在四端打开后的字节，并检查 CLI 同名保护。测试依赖 Chrome、Playwright Core、Python 3 及 Android 模拟器专用脚本。

## 常规检查

终端使用见[命令行指南](../core/apate-cli/README.zh-CN.md)。在 core 目录执行 `cargo test --locked --offline --release -p apate-cli`，同时检查新旧命令入口、中文帮助、机器输出及交互输入。构建后，在产品仓库根目录执行 `python3 verification/velune-cli.py core/target/release/velune core/target/release/apate-cli`，自定义目标目录时换成实际路径。官网目录的 `scripts/check-motion.cjs` 另验动态背景和下载。

使用合成样本。网页回归依赖 Playwright Core、Chrome、Edge 及正式 CLI。SITE 指向本机预览根地址并以斜线结尾。URL 指向同站的 app/Velune.html。CLI 为本机可执行文件路径。下列脚本从产品工作树根目录运行。

```sh
node verification/velune-tour.cjs
node verification/velune-touch.cjs
node verification/velune-covers.cjs
node verification/velune-bounds.cjs
node verification/velune-roundtrip.cjs chrome msedge
```

移除 URL 后重复最后一条验证断网 HTML。安卓测试使用 assembleDebug 和 assembleDebugAndroidTest，运行器为 io.github.cerberus0x.velune.debug.test/androidx.test.runner.AndroidJUnitRunner。测试类保留 com.apate.android 命名空间。只允许通过 android/scripts/emulator_adb.sh 操作一台隔离模拟器，禁止真机。隔离测试模拟器（默认 `VeluneTest`，可用 `VELUNE_AVD` 指定）在应用私有缓存 cover-check 下创建一次性 pw 和 Mixed 合成目录（含 range.bin 和内容为 Velune 的旅行.txt）。每次使用空目录，先运行 CoverInteropTest 的 sevenTemplates，再执行 node verification/velune-interop.cjs。该脚本仅在此隔离环境使用，核对手机写入的七种外观和离线导出的原内容。不得保存凭据或原始日志。

用 `python3 verification/velune-release.py /path/to/velune` 验证七种封面的写入、拒绝覆盖、错误密码和逐字节导出。

# 历史候选复验

只使用合成文件。启动前确认构建机有 Rust、目标平台工具链、Node.js、Python 3 和所需的本地依赖。以下命令从集成仓根目录执行。生成的目标程序只适用于相应系统和处理器。

```sh
cd core
cargo test --workspace --offline --locked
cargo test --offline --locked -p apate-cli --features mp4-lab --test mp4_cli_e2e
cargo clippy --workspace --all-targets --offline --locked -- -D warnings
bash ./build-local.sh -p apate-cli --offline
cd ../web-restorer
node scripts/build-v2.mjs
node --test
cd ..
python3 -B verification/local-recovery.py
```

第二条命令只测试实验性 MP4 适配。面向用户的 CLI 保持默认功能集。本地交付时通过 build-local.sh 构建 CLI，避免包含开发机的 Cargo 缓存路径。Android 构建脚本和 Web 打包脚本也会处理此路径。独立 V1 读器位于 web-restorer/dist/1.0.0-rc.1，双模式读器位于 web-restorer/dist/2.0.0-rc.1。[离线取回说明](../web-restorer/OFFLINE-V2.md)包含单项、整包、失败和回退操作。

本地脚本使用 Unix CLI 创建带两种凭据的临时副本。创建后移除临时源文件，再把读器和改名副本分别放入两个干净目录，每次只向读器传一种凭据。核对路径、目录、空文件、U+FEFF 前缀、原始字节、仅预览不写入和已有文件不可覆盖。每次生成随机材料，摘要会变化。成功后临时目录自动移除。

## 可选浏览器检查

开发机已有 playwright-core 和可运行的 Chromium 时，将 NODE_PATH 指向含 playwright-core 的 node_modules，APATE_TEST_CHROMIUM 指向浏览器可执行文件。浏览器运行时与仓库分开。执行以下命令，在全新离线上下文内重新打开实际下载的两个 ZIP 并比对 CRC 和内容。

```sh
python3 -B verification/local-recovery.py --browser
```

## Android 检查

遵守 [Android 设备约束](../android/README.md) 和 [本地构建说明](../android/VAULT.md)。仅允许合成专用模拟器和 android/scripts/emulator_adb.sh。主机脚本不会自动安装应用或操作设备。VaultInteropTest 中 fromIsolatedCli、createForOtherReaders、recoverFixture 与 measureFixture 需要先在应用的合成测试缓存中准备对应输入。没有输入时跳过，常规仪器测试的总数不能证明四项已经执行。实测时需记录单独运行的结果，并在主机重新打开输出核对字节和目录。禁止提交口令、恢复密钥、私有路径和个人样本。
