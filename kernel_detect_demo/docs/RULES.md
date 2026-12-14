# 规则与证据语义

本文件说明 `kernel_detect_demo` 的规则 ID、严重度、置信度和误报边界。
规则实现位于 `app/src/main/cpp/probes.cpp` 与 `app/src/main/cpp/rules.cpp`。

## 严重度

| 等级 | 含义 |
|---|---|
| `CRITICAL` | 直接内核模块/接口指纹，普通 App 视角已能确认对应痕迹 |
| `HIGH` | 隐藏模块强旁证或明确的 root 环境信号 |
| `MEDIUM` | 环境异常，需要与其他证据域联合判断 |
| `LOW` | 弱旁证，可能由 OEM / 工程机 / 时序造成 |
| `INFO` | 基线、覆盖度和能力说明等，不参与风险升级 |

## 风险等级

| 等级 | 条件 | 建议动作 |
|---|---|---|
| `R4_CRITICAL` | 至少一条 `CRITICAL` | 复核；不要单靠客户端封禁 |
| `R3_HIGH` | 至少一条 `HIGH` | 二次检测 / 限制高价值动作 |
| `R2_MEDIUM` | 至少一条 `MEDIUM` | 记录并提高复查频率 |
| `R1_LOW` | 只有 `LOW` | 记录，不影响正常体验 |
| `R0_NORMAL` | 无发现且覆盖率 `HIGH` | 当前视图未命中 |
| `R_UNKNOWN` | 核心源不可读且无直接证据 | 不能当作干净 |

覆盖率由通用模块视图（`kernel:proc_modules`、`kernel:sys_module`、
`kernel:kallsyms`）、本项目主目标视图（`kernel:proc_soc_targets` /
`kernel:proc_soc_info`）和 `runtime:mountinfo` 共同计算。Android 16/17 的
`untrusted_app` 经常读不到通用模块视图，此时最高覆盖率为 `MEDIUM`；
没有命中时输出 `R_UNKNOWN`，不会退化成 `R0`。

## 直接 NeoZygisk 规则

| ID | 触发 | 等级 | 证据语义 |
|---|---|---|---|
| `KD-NZ-001` | `/proc/soc_info` 出现至少 3 个 `cpu/cores/chip_id/revision` | CRITICAL | 本项目 proc 伪装根的强指纹 |
| `KD-NZ-002` | 可见 `parameters/path_hide` 或 `mnt_guard` | CRITICAL / HIGH | 模块参数未随目录改名隐藏 |
| `KD-NZ-003` | `parameters/target_path` 值含 `/data/system_de/neozygisk` | CRITICAL | 项目专用路径，直接命中 |
| `KD-NZ-004` | `/data/system_de/neozygisk` 等用户态路径存在 | MEDIUM / LOW | **只证明 NeoZygisk 用户态残留，不证明 LKM 已加载** |
| `KD-NZ-005` | `/proc/soc_info` 只出现部分特征入口 | HIGH | 功能开关不同或目录被部分裁剪 |
| `KD-NZ-006` | `TMP_PATH` / environ 含 `/data/adb` + `zygisk` 或 `neozygisk` | HIGH / CRITICAL | 运行环境/注入侧证据，不是模块列表 |
| `KD-NZ-007` | 自身 maps / fd 出现 NeoZygisk 路径 | CRITICAL | 进程被注入或持有项目路径 fd |
| `KD-NZ-008` | `/proc/modules` 或 `/sys/module/neozygisk_kernel` 可见 | HIGH | `hide_module=0` 或模块未隐藏 |
| `KD-NZ-009` | `/sys/module/soc_info` 的 taint/参数/版本残影 | HIGH | 旧版 `kobject_rename` 残留；新版 `hide_module=1` 移除 sysfs，不再命中 |
| `KD-NZ-011` | `/proc/kallsyms` 出现 `neozygisk` / `nz_guard_copy_mnt_ns` | CRITICAL | 仅在 kallsyms 可读且未隐藏时命中 |
| `KD-NZ-012` | `/proc/neozygisk_mnt_audit` 或同名 sysfs 模块存在 | HIGH | 开发/验证用只读审计模块 |

### `KD-NZ-004` 为什么不是 CRITICAL

`/data/system_de/neozygisk` 是 NeoZygisk 的用户态工作目录。它可以在以下情况存在：

- 模块已安装但内核模块未加载；
- 内核模块加载失败；
- 用户态清理/监控仍在运行；
- 旧版本残留。

因此它只能证明“设备上存在 NeoZygisk 痕迹”，不能证明“内核模块正在执行”。
真正指向内核模块的是 `/proc/soc_info`、`/sys/module/soc_info` 参数、taint、
`/proc/modules` 名称或 kallsyms 符号。

## 通用隐藏 LKM 规则

| ID | 触发 | 等级 | 说明 |
|---|---|---|---|
| `KD-GEN-001` | loadable `/sys/module/X` 不在 `/proc/modules`，且无 `initstate` | HIGH | 旧版 `UNFORMED` + sysfs 残留；新版移除 sysfs 后不再命中 |
| `KD-GEN-002` | `tainted & 4096` 但没有可见 OOT 模块 | HIGH | 需 `proc_modules` 可读；全局 OOT 可能来自 KernelSU 或其他模块 |
| `KD-GEN-003` | kallsyms 模块标签不在 `/proc/modules` | HIGH | 隐藏模块若仍保留 kallsyms 标签会命中 |
| `KD-GEN-004` | proc 与 sysfs 模块视图不一致 | MEDIUM | 热加载/卸载可能造成瞬时差异 |
| `KD-GEN-005` | `unicode_enable`+`inode_enable` 等隐藏模块参数族 | MEDIUM | 已知路径隐藏 LKM 的参数组合 |
| `KD-GEN-006` | `soc_info` 的 version/参数残影 | MEDIUM | 名称碰撞可能，不单独判死 |
| `KD-GEN-007` | 非标准 `/proc/<dir>` 出现 `chip_id`+`revision` 组合 | HIGH | 防 proc 根改名 |

`KD-GEN-001` 只在 `initstate` 明确返回 `ENOENT` 时触发；`EACCES` 不会当成
隐藏候选。built-in 模块通常没有 `coresize` / `srcversion`，因此不会被当成
loadable 模块。

## Mount / namespace 规则

| ID | 触发 | 等级 | 说明 |
|---|---|---|---|
| `KD-MNT-001` | root mount 无 `master:` 标签 | LOW | OEM 差异或用户态 Clean 都可能 |
| `KD-MNT-002` | mount 很多但 master 标签 ≤ 2 | LOW | `mnt_guard` 归一化旁证 |
| `KD-MNT-003` | 可见 `/data/adb/modules`、`KSU`、`magisk`、`APatch`、`overlay` | MEDIUM | 明确 root 挂载残留 |
| `KD-MNT-004` | shared peer group 无对应 master | LOW | peer ID 全局分配，可能合法 |

`mnt_guard` 的 `copy_mnt_ns` inline hook 本身不能从 App 直接枚举；mount 传播
塌缩只是旁证。不要仅凭 `KD-MNT-001/002` 判断内核模块。

## 启动 / 内核姿态

| ID | 触发 | 等级 | 说明 |
|---|---|---|---|
| `KD-BOOT-001` | `verifiedbootstate=orange/red`、`flash.locked=0`、`vbmeta=unlocked` | MEDIUM | Bootloader 解锁上下文 |
| `KD-BOOT-002` | SELinux permissive | HIGH | 高风险环境信号 |
| `KD-BOOT-003` | cmdline/bootconfig 含 root 框架 token | MEDIUM | 弱旁证 |
| `KD-BOOT-004` | `uname` / `/proc/version` / osrelease 不一致 | LOW | 可能是改写，也可能是厂商字符串 |
| `KD-BOOT-005` | `kptr_restrict=0` | LOW | 内核地址暴露 |
| `KD-BOOT-007` | Build.TAGS 含 `test-keys` / `dev-keys` | LOW | 工程机/模拟器常见 |
| `KD-BOOT-010` | 内核版本含 root 框架 token | MEDIUM | 自定义内核弱指纹 |

`/proc/cmdline`、`/proc/bootconfig`、`/sys/fs/selinux/enforce` 在普通 App
视角下经常 `DENIED`；此时状态为 `unknown`，不算正常。

## 运行时完整性

| ID | 触发 | 等级 | 说明 |
|---|---|---|---|
| `KD-RT-001` | `TracerPid != 0` | MEDIUM | 调试器/注入器可能附加 |
| `KD-RT-002` | self maps 出现 Frida/Gadget/Xposed/Riru/Zygisk 等 | HIGH | 只描述当前进程 |
| `KD-RT-003` | self fd 指向注入路径 | HIGH | 只描述当前进程 |
| `KD-RT-004` | self maps/fd 出现 `/data/adb` | MEDIUM | root 环境上下文 |
| `KD-RT-006` | `CapEff` 含 `CAP_SYS_ADMIN` | HIGH | 普通 App 不应有 |

这些规则与内核模块检测共享报告，但证据域独立；发现 Frida 不等于发现内核模块。

## 本地基线与时序

| ID | 触发 | 等级 | 说明 |
|---|---|---|---|
| `KD-BASE-001` | 首次创建本地基线 | INFO | 仅当前安装实例 |
| `KD-BASE-000` | Build fingerprint 变化，基线重置 | INFO | 换 ROM/OTA 正常 |
| `KD-BASE-002` | `/proc/modules` 集合变化 | LOW | 热加载/卸载可能 |
| `KD-BASE-003` | `/proc/soc_info` 入口在基线后出现 | HIGH | 强漂移信号 |
| `KD-BASE-004` | OOT taint 新出现 | MEDIUM | 需结合当前模块视图 |
| `KD-TIME-001` | `fstat` 相对 `fcntl`/`faccessat` 明显变慢 | LOW | 疑似 `vfs_getattr` kretprobe；调度噪声 |

本地基线不是固件基线，不能用于“设备型号级”白名单。

## 证据状态

| 状态 | 含义 | 是否可视为无异常 |
|---|---|---|
| `READ_OK` | 读取并解析成功 | 只说明该视图未命中 |
| `READ_PARTIAL` | 读取成功但截断 | 否 |
| `DENIED` | DAC/SELinux 拒绝 | 否 |
| `MISSING` | 路径不存在/设备不提供 | 否，需按能力判断 |
| `PARSE_ERROR` | 格式异常 | 否 |
| `TIMEOUT` | 超时 | 否 |
| `UNSUPPORTED` | 当前版本/ABI 不支持 | 否 |

`MISSING` 对 `/proc/soc_info` 这类“模块未加载时本就不存在”的路径是正常能力，
但仍不能单独证明设备没有 KPM/内嵌代码。

## 能力对照源

| 数据源 | 用途 |
|---|---|
| `kernel:proc_control` | 用 `/proc/self/status`、`/proc/cpuinfo` 等通用 proc 文件确认 App 的 proc stat 能力 |
| `kernel:sysfs_control` | 用 `/sys/module/kernel/parameters/panic` 确认 App 是否能读通用 sysfs 模块参数 |
| `kernel:proc_soc_targets` | 不依赖 `/proc` 目录枚举，直接 stat `/proc/soc_info/{cpu,cores,chip_id,revision}` |
| `kernel:sysfs_targets` | 不依赖 `/sys/module` 目录枚举，直接读取 `soc_info` / `neozygisk_kernel` 的已知文件 |

Android 16/17 的 `untrusted_app` 往往 `kernel:proc_control=READ_OK`，但
`kernel:sysfs_control=DENIED`；此时 `/proc/soc_info` 定点 stat 是主路径，
sysfs 参数残影只能作为“有则更好”的加分证据。

## 明确不做的利用面

本 Demo 不评估 root LPE / CVE 可利用性，不包含提权利用代码，也不根据
内核版本推断“可被提权”。这类内容需要独立的漏洞评估和授权实验环境，
不属于普通用户态检测 Demo 的范围。
