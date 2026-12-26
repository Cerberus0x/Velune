> Velune 当前试装版请看 [复验入口](README.md)。下文为 P1-C3 及更早版本流程，历史安装标识和只读网页不适用于当前试装包。

# LF-R1 本地合成样本实验

代码底座为 P1-10 的 99e6a7253fb2167b4bfa95b2b4fcf4caee8b5a04。新增读取器和写入命令默认关闭。Safe V2 仍是 0.1-candidate。只使用合成文件和临时凭据。保留独立的 .velune 和公开原件，在本地非同步目录实验。选定存储服务可能另行同步。公开面具、文件结构、体积、时间和附件可被观察，编辑或转码可能删除载荷。

## 离线恢复

macOS 实验 CLI 的运行不依赖 Rust、FFmpeg 或网络。先在报告交付目录按 SHA256SUMS 校验。下例假设 APATE 指向已校验的实验程序。每个写命令分别从标准输入读取一次临时口令，另可使用 --recovery-key-env 并只传临时环境变量名。不要将凭据写入命令行、脚本、报告或历史。每步确认成功再继续，输出选不存在的新路径。

```sh
"$APATE" lf-probe renamed.bin
"$APATE" lf-extract renamed.bin recovered.velune --passphrase-stdin
"$APATE" verify recovered.velune --passphrase-stdin
"$APATE" list recovered.velune --recursive --passphrase-stdin
"$APATE" export recovered.velune --out-dir restored --passphrase-stdin
```

对于现成独立快照，从 verify 开始。面具统一先 lf-extract，再用原命令处理独立快照。lf-probe 的 HEADER_ONLY 只说明找到头。VERIFIED_ALL 只认证内层。明文导出后请与独立目录清单和摘要核对。网页只能在 ZIP 预算内导出，超出预算请用离线 CLI。浏览器、Android 不能识别时保留原件，不能把破损的 V2 文件改当 V1。

## 创建可丢弃的实验副本

```sh
"$APATE" lf-wrap synthetic.velune public.mp4 copy.mp4 --passphrase-stdin --cancel-file stop-request
"$APATE" lf-wrap synthetic.velune public.png copy.png --passphrase-stdin
```

实验写入要求本地可定位的普通文件。目标卷至少需要完整新增输出及 16 MiB 余量。若保留独立快照或还需明文导出，另行预留空间。另一个进程可创建指定取消文件发出请求。退出前检查最终结果，进度不代表成功。失败时保留原件，检查清理状态。进程被强制终止可能留下同目录 .apate.archive.进程号.随机值.tmp。重启选新目标，先核对具体临时文件身份和来源，禁止批量删除，也不要把临时项当成已验证副本。

## 复现

在隔离树根目录，使用项目既有离线工具链。按证据记录配置浏览器及 Playwright Core。下面各项独立执行。大样本每次仅选一档，留足两个完整样本及系统余量，避免在同步目录生成。S5 不在脚本范围。

```sh
bash core/build-local.sh -p apate-cli --features lf-lab --offline
export APATE="$PWD/core/target/release/apate-cli"
APATE_LF_LAB=1 CARGO_NET_OFFLINE=true node web-restorer/scripts/build-v2.mjs
python3 -B verification/lf-masks.py --browser
python3 -B verification/lf-masks.py --browser --large
python3 -B verification/lf-profiles.py "$APATE"
python3 -B verification/lf-faults.py "$APATE"
python3 -B verification/lf-doclab.py --cli "$APATE"
python3 -B verification/lf-screen.py
python3 -B verification/lf-geometry.py
python3 -B verification/lf-scale.py s1 --cli "$APATE"
```

lf-scale 的档位依次为 s1、s2、s3a、s3b、s3c、s4，大小指完整加密载荷。lf-geometry 仅验证稀疏结构。真实播放器、正式办公应用、原生 Windows 和独立专业审计各自单列。Android 严格遵守 android/README.md，只在独立测试模拟器与指定包装脚本上运行。lf-client-size.py 仅在已安装对应实验包和测试包的专用 Apate_LF_R1 模拟器或离线 Chrome 上运行。实验调试包和旧版可能使用相同应用标识，不要在日常设备安装。

## LF-R1 修复候选 R2

- MP4 的 LF 入口要求唯一且受支持的主品牌、单一非空 mdat、单一 moov、至少一个有媒体描述和样本表的视频轨道。试验范围为 isom、iso2、mp41、mp42、avc1 主品牌和 AVC 或 MPEG-4 Visual 视频样本。常规字幕、音频和封面可随视频保留。结构检查不等于逐帧解码。独立 UUID 实验写开关与 LF 实验开关分离，旧命令不用于创建 LF 文件。
- PNG 只允许 8 位非隔行灰度、灰度加透明度、RGB 和 RGBA。单边上限 32,768，含行过滤器的解压数据上限 128 MiB，IDAT 合计上限 160 MiB。跨块连续检查 zlib 结束、行长度和过滤器，拒绝 APNG、调色板和尾部额外压缩流。只在 LF 构建引入 flate2 的纯 Rust 后端，离线环境需先备齐 Cargo.lock 对应缓存。
- 这些限制用于拒绝未验证的输入，不能作为实测尺寸承诺。读取历史独立文件和 §9 UUID 文件仍可使用 P1-10 的恢复工具。实验样本请保留独立副本。

## P1-C2 本地实验补充

仍用独立 .velune 作输入，已有文件不覆盖。lf-wrap 的三个路径依次是已验证的快照、公开封面和新建文件。先保留独立快照，再制作可丢弃的副本。重新编码、优化、重封装、另存或平台压缩都可能移除整个备份。即使仍能播放，凭据也无法补回缺失字节。先从接收端副本完整取回并核对。公开外观不在内层认证范围。仅使用合成样本。

除上述 MP4、PNG 外，C2 支持基线单扫描 JPEG（.jpg 和 .jpeg 同族）、GIF89a、非分片 qt 品牌 MOV、带合适 SeekHead 和预留空间的已知长度 MKV，以及严格限定的 ASCII、经典 xref、简单目录 PDF。MKV 和 PDF 含可见且可独立提取的 backup.apate 附件。文档签名、加密、增量更新、已有附件等不在写入范围。PDF 用于受控生成的模板，不能把普通 PDF 都当作支持输入。

JPEG、GIF、MKV、PDF 的快照上限为 128 MiB（含头和清单），封面最多 16 MiB，后两者另预留 2 KiB。MOV 独立实测到 128 MiB 快照。Web 的 128 MiB 是含路径等开销的导出 ZIP 预算。Android 和 Web 的新增路径仅恢复，未提供七种外层的创建界面。

在上文环境中，使用 Python 3.11 以上、FFmpeg、Poppler。额外媒体检查使用 macOS sips、sRGB 配置和 djpeg。互通检查使用独立环境中的 PyNaCl 1.6.2。不得使用 Python 优化模式。浏览器脚本需要可解析 playwright-core。最后两个设备脚本要求已配置专用 隔离测试 模拟器、16 KiB 页、已安装的实验与测试包，遵照 android/README.md，禁止连日常设备。

```sh
export C2_CLI="$APATE"
python3 -B verification/c2.py 1200000 0
python3 -B verification/c2.py 67108864 1
python3 -B verification/c2-boundary.py
python3 -B verification/c2-limits.py
python3 -B verification/c2-media.py
python3 -B verification/c2-compat.py
python3 -B verification/c2-licenses.py
python3 -B verification/c2-interop.py "Google Chrome" "Microsoft Edge"
python3 -B verification/c2-interop.py Android
python3 -B verification/c2-reverse.py
```

## P1-C3 本地候选

用相同的 lf-lab 构建生成 CLI、WASM 和 Debug APK，C2_CLI 指向本次可执行文件。普通构建不启用实验开关。七种外层按上文的限定结构验收。离线 Web 只取回和导出，不创建外层。用 APATE_LF_LAB=1 构建 Android 的 assembleDebug 与 assembleDebugAndroidTest。仅在专用 16 KiB 页 隔离测试 模拟器中安装。命令相对项目根目录，设备测试不能并行。

```sh
python3 -B verification/c3-compat.py
python3 -B verification/c2-compat.py
python3 -B verification/c2-interop.py 'Google Chrome' 'Microsoft Edge'
python3 -B verification/c3-android.py
python3 -B verification/c2-interop.py Android
python3 -B verification/c2-reverse.py
android/scripts/emulator_adb.sh shell am instrument -w -e syntheticPicker C3 -e class com.apate.android.vault.CoverInteropTest#localPickerPublication com.apate.android.test/androidx.test.runner.AndroidJUnitRunner
android/scripts/emulator_adb.sh shell am instrument -w -e class com.apate.android.vault.CoverInteropTest#cancellationBetweenLastCheckAndPublication com.apate.android.test/androidx.test.runner.AndroidJUnitRunner
```

第一条为独立 Python 夹具写、Rust 读，第二条为 Rust 写、Python 读。二者仅作候选互通抽样。设备缓存脚本用随机临时凭据和合成目录。系统选择器测试仅在专用模拟器内使用新建的 Documents/ApateC3 文件夹，选择后等待测试结束。测试会核对初始目录，删除本次创建且已核验的新文件。不要授予其他目录。最后一项单独验证最终检查后的取消和提交两种顺序。

依赖盘点时，将 D 指向隔离临时目录，在 android 下以 --offline --init-script ../verification/c3-inventory.gradle :app:c3Inventory 输出 deps.json。设置 C3_ARTIFACTS 为该路径，C3_NOTICES 为新目录，GRADLE_USER_HOME、CARGO_HOME 指向对应缓存，运行 verification/c3-notices.py。生成材料只供核对。

本页仅用于历史实验复现。Velune 1.0 正式功能和验证方法见 [当前指南](README.md)。
