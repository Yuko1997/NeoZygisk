# Kernel Detect Demo

一个**单 APK、纯用户态、无 Root、无权限、无网络**的 NeoZygisk 内核模块检测 Demo。

它不试图枚举“所有内核模块”，也不承诺对抗完全受控的内核。目标是把普通
Android App 在当前 SELinux / UID 沙箱下能看到的证据尽量挖干净，并对
`DENIED` / `MISSING` / `PARSE_ERROR` 保持诚实：**读不到不等于干净**。

## 定位

本项目针对 `D:\Project\NeoZygisk\kernel_module` 里的运行时模块做重点检测：

- `/proc/soc_info` 根目录及其 `cpu` / `cores` / `chip_id` / `revision` 入口；
- 旧版 `hide_module=1` 仍保留的 `/sys/module/soc_info` 目录；2026-12-08
  之后的构建会整体移除该目录；
- `path_hide` / `mnt_guard` / `target_path` / `hide_module` 等模块参数；
- `/proc/modules` 中的 `neozygisk_kernel` / `neozygisk_mnt_audit`；
- `/proc/kallsyms` 中的 `neozygisk` / `nz_guard_copy_mnt_ns` 符号；
- `tainted` 的 out-of-tree 位与“没有可见 OOT 模块”的组合；
- `copy_mnt_ns` 归一化后可能留下的 mount 传播塌缩旁证；
- `/data/system_de/neozygisk`、`/data/adb/neozygisk` 等用户态残留。

同时保留一组通用的隐藏 LKM / Root 环境旁证，方便对照其他模块。

## 明确不做

- 不读取内核内存，不调用 Root，不依赖系统签名或厂商预装权限。
- 不把 `/proc/modules` 为空、某个数据源 `DENIED` 或某个目录不存在当作“安全”。
- 不把 `/data/system_de/neozygisk` 等用户态目录直接判为“内核模块已加载”。
- 不做 KPM / 内核镜像 / 启动链的通用枚举；普通 App 没有这个能力。
- 不包含任何提权利用代码，也不评估 root LPE / CVE 可利用性；提权漏洞不在
  本 Demo 的范围内。
- 不上传任何数据，不请求网络权限，不采集 IMEI / 序列号 / 账号等信息。

## 目录

```text
kernel_detect_demo/
  app/src/main/cpp/        Native 采集、解析、规则、JSON
  app/src/main/java/       单 Activity 报告界面
  app/src/main/res/        Material 风格的本地资源
  host_tests/              纯 C++ parser/rule 主机测试
  docs/RULES.md            规则与证据语义
```

## 构建

环境：JDK 17+、Android SDK 36、Build Tools 36.0.0、NDK 27.2.12479018、
CMake 3.31.6。工程自带 `local.properties` 指向本机 SDK（已被根仓库
`.gitignore` 忽略）。

在 `kernel_detect_demo` 下：

```powershell
..\gradlew.bat -p . :app:assembleDebug
```

产物：

```text
app/build/outputs/apk/debug/app-debug.apk
```

如果 Gradle/NDK 构建在 Codex 沙箱内报 SDK jar `AccessDeniedException`，
按项目规范把构建命令提到沙箱外执行。

## 运行与读取报告

```powershell
adb install -r app\build\outputs\apk\debug\app-debug.apk
adb shell am force-stop dev.saran.kerneldetect
adb shell am start -n dev.saran.kerneldetect/.MainActivity
adb shell run-as dev.saran.kerneldetect cat files/last_report.json
```

报告同时写入应用私有目录 `files/last_report.json`，界面里可以复制 JSON 或
通过系统分享面板导出。Demo 没有网络权限。

## 主机测试

`host_tests` 只编译纯解析/规则代码，不依赖 Android 头文件。MinGW 的
`as.exe` 在本机需要从 `C:\mingw64\bin` 解析 DLL，因此建议：

```powershell
g++ -B C:\mingw64\bin -static -std=c++20 -Wall -Wextra `
  -Wno-unused-parameter -I app\src\main\cpp `
  host_tests\parser_tests.cpp app\src\main\cpp\parsers.cpp `
  app\src\main\cpp\model.cpp app\src\main\cpp\rules.cpp `
  app\src\main\cpp\json_writer.cpp -o host_tests\parser_tests.exe
.\host_tests\parser_tests.exe
```

已验证：`all host parser/rule tests passed`。

## 规则摘要

完整表见 `docs/RULES.md`。

| 规则 | 说明 | 初始等级 |
|---|---|---|
| `KD-NZ-001` | `/proc/soc_info` 出现 NeoZygisk 特征入口组合 | CRITICAL |
| `KD-NZ-002` | 可见 `path_hide` / `mnt_guard` 等参数 | CRITICAL / HIGH |
| `KD-NZ-003` | `target_path` 参数含 `/data/system_de/neozygisk` | CRITICAL |
| `KD-NZ-004` | NeoZygisk 用户态目录/调试目录存在 | MEDIUM / LOW |
| `KD-NZ-005` | `/proc/soc_info` 只出现部分入口 | HIGH |
| `KD-NZ-006` | `TMP_PATH` / 环境变量含 NeoZygisk 标记 | HIGH / CRITICAL |
| `KD-NZ-007` | 自身 maps / fd 出现 NeoZygisk 路径 | CRITICAL |
| `KD-NZ-008` | `/proc/modules` 或 `/sys/module` 出现模块名 | HIGH |
| `KD-NZ-009` | `soc_info` 隐藏模块的 taint/参数/版本残影 | HIGH |
| `KD-NZ-011` | kallsyms 出现 NeoZygisk 符号 | CRITICAL |
| `KD-NZ-012` | `neozygisk_mnt_audit` 调试模块存在 | HIGH |
| `KD-GEN-001` | 任意 loadable sysfs 模块不在 `/proc/modules` | HIGH |
| `KD-GEN-002` | OOT taint 存在但没有可见 OOT 模块 | HIGH |
| `KD-GEN-003` | kallsyms 模块标签不在 `/proc/modules` | HIGH |
| `KD-GEN-004` | proc / sysfs 模块视图不一致 | MEDIUM |
| `KD-GEN-005` | 隐藏模块参数族（如 `unicode_enable`+`inode_enable`） | MEDIUM |
| `KD-GEN-006` | `soc_info` 版本/参数残影 | MEDIUM |
| `KD-GEN-007` | 非标准 `/proc/<dir>` 出现 NeoZygisk 入口组合 | HIGH |
| `KD-MNT-001/002` | root 传播标签缺失 / master 树塌缩 | LOW |
| `KD-MNT-003` | 可见 `KSU` / `magisk` / `APatch` / 模块挂载 | MEDIUM |
| `KD-MNT-004` | peer group gap | LOW |
| `KD-BOOT-001` | Bootloader 解锁 / 验证状态异常 | MEDIUM |
| `KD-BOOT-002` | SELinux permissive | HIGH |
| `KD-BOOT-003/010` | 启动参数 / 内核版本含 root 框架 token | MEDIUM |
| `KD-BOOT-005/007` | `kptr_restrict=0` / test-keys | LOW |
| `KD-RT-001` | TracerPid 非 0 | MEDIUM |
| `KD-RT-002/003` | 注入库或 `/data/adb` 路径出现在 maps/fd | HIGH / MEDIUM |
| `KD-RT-004` | self maps/fd 出现 `/data/adb` | MEDIUM |
| `KD-RT-006` | App 进程带 `CAP_SYS_ADMIN` | HIGH |
| `KD-ROOT-001/002` | `/data/adb/modules` 或 root 管理器目录存在 | MEDIUM |
| `KD-BASE-001..004` | 本地基线创建 / 模块漂移 / soc 入口漂移 / taint 漂移 | INFO..HIGH |
| `KD-TIME-001` | `fstat` 相对时序异常，疑似 `vfs_getattr` kretprobe | LOW |

## 真机可见性结论

在 Android 16 / 17 的 `untrusted_app` 域实测：

- `/proc/modules` 是 `0444` 但 SELinux 标签为 `proc_modules`，App 读取返回
  `EACCES`；
- `/proc/kallsyms`、`/proc/sys/kernel/tainted`、`/proc/cmdline` 同样
  `EACCES`；
- `/sys/module` 目录对 App 枚举返回 `EACCES`。

因此 Demo 专门增加了**已知路径定点探测**：

- `/proc/soc_info/{cpu,cores,chip_id,revision}`；
- `/sys/module/soc_info/{version,taint,parameters/*}`；
- `/sys/module/neozygisk_kernel/{version,taint,parameters/*}`。

目录枚举被拒时，定点路径仍可能可用；如果定点路径也是 `DENIED`，报告保留
`DENIED`，不会退化成“干净”。

实测还发现：即使 `/sys/module/kernel/parameters/panic` 是 `0644`，App 读取
仍然 `EACCES`，因此 `kernel:sysfs_control` 会显示 `DENIED`。这意味着
`/sys/module/soc_info` 参数残影在 Android 16/17 上不是可靠主路径；
`/proc/soc_info` 的定点 stat（返回 `MISSING` 而不是 `DENIED`）才是本项目
内核模块的主检测面。

另外，`/proc/modules`、`/proc/kallsyms`、`/proc/sys/kernel/tainted` 这类
特殊标签文件连 `stat` 都可能返回 `EACCES`；`kernel:proc_control` 使用
`/proc/version`、`/proc/uptime`、`/proc/self/status`、`/proc/cpuinfo`
这类通用 proc 文件做能力对照。通用 proc 可 stat、而 `/proc/soc_info/*`
返回 `MISSING`，才说明定点探测本身是有效的。

## 已验证的负样本

- Android 17 x86_64 模拟器（`Pixel_Android17`）：APK 安装、启动、扫描、
  写入 JSON 成功；`/proc`、`/sys/module` 被 SELinux 拒绝时结论为
  `R2_MEDIUM`，只命中 NeoZygisk 用户态残留和本地基线 INFO。
- OnePlus CPH2449（Android 16 / arm64 / KernelSU 5.15.180）：APK 安装、
  扫描、JSON 读取成功；`/proc/soc_info` 不存在，`proc_modules` / `sys_module`
  被拒绝，结论为 `R2_MEDIUM`，没有把用户态目录误报成 R4。

真实 App 视角的 `DENIED` 是结果的一部分，报告中会明确显示数据源状态。

## 阳性验证建议

在授权实验设备上：

1. 以 `hide_module=0` 加载 `neozygisk_kernel.ko`：应命中 `KD-NZ-008`
   （`/proc/modules` 可见时）、`KD-NZ-001`、`KD-NZ-002`。
2. 以 `hide_module=1` 冷启动：应命中 `/proc/soc_info` 特征入口；
   `/sys/module/soc_info` 在新构建中应为 `MISSING`，因此
   `KD-NZ-009` / `KD-GEN-001` 不应命中。若 `/proc/modules` 可读，全局
   `taint=O` 仍可能由 KernelSU 或其他 OOT 模块造成，`KD-GEN-002` 仍可能命中。
3. 开启 `path_hide=1`：`/data/system_de/neozygisk` 的 `stat` 应返回 `ENOENT`，
   但不应因此清除内核侧证据。
4. 开启 `mnt_guard=1`：`/proc/self/mountinfo` 的 master 树可能塌缩，
   仅作为 LOW 旁证，必须与内核模块证据联合判断。

不要在生产设备或未授权设备上加载测试模块。

## 本次验证记录

- `:app:assembleDebug` 成功；产物 `app-debug.apk` 无权限，包含
  `arm64-v8a` / `x86_64` 两个 ABI。
- `:app:lintDebug` 成功。
- `host_tests/parser_tests.exe`：`all host parser/rule tests passed`。
- Android 17 x86_64 模拟器：安装、启动、扫描、JSON 读取成功；结论
  `R2_MEDIUM`，覆盖率 `MEDIUM`，无崩溃。
- OnePlus CPH2449 / Android 16 / arm64：安装、启动、扫描、JSON 读取成功；
  结论 `R2_MEDIUM`，覆盖率 `MEDIUM`，无崩溃。
- 两端都没有加载 NeoZygisk 内核模块（`/proc/soc_info` 缺失），所以
  **硬件上的阳性路径未被触发**；`KD-NZ-001..003` 等阳性规则由 host 规则测试
  和代码审查覆盖。需要授权实验设备加载模块后再做最终阳性验收。

## 已知限制

- 内核可以向 App 伪造或过滤所有 `/proc`、`/sys`、`/proc/self` 视图；
  本 Demo 没有独立可信观测点。
- 普通 App 无法通用枚举 KPM、内嵌内核代码或修改后的 boot 镜像。
- 本地基线只针对当前安装实例，不是固件基线；换 ROM / OTA 会自动重置。
- `KD-TIME-001` 是相对时序旁证，受调度、seccomp、虚拟化影响。
- 结论不能直接作为封禁依据；生产环境应接入服务端基线、Play Integrity /
  OEM 证明和人工复核。
