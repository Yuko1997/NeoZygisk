# NeoZygisk kernel modules

本目录构建发布用运行时模块：

- `neozygisk_kernel.ko`：发布用运行时模块，包含 lifecycle、path_hide、mnt_guard
  三个 feature。

只读挂载审计模块 `neozygisk_mnt_audit.ko` 已拆到
[`kernel_audit/`](../kernel_audit/README.md)，开发/验证用，不随 Release 打包。

lifecycle/path_hide 不修改内核 text。`mnt_guard=1` 会 inline hook `copy_mnt_ns`，
用一个 CFI 签名一致的空壳 trampoline 调用原函数，然后在新 namespace 安装前做
传播归一化和模块挂载过滤。

上一版发布配置在 arm64 真机完成多次冷启动验证：`hide_module=1` 时
`/proc/modules` 不再出现 `neozygisk_kernel`，`/sys/module/neozygisk_kernel`
不存在；path_hide 对 app uid 正常返回 `ENOENT`，lifecycle 下
monitor 正常接收事件，mnt_guard 保持 `takeover=1`。LKM_Neko 延迟加载后仍保持
`active=3`，两边可以共存。2026-12-08 的最终构建进一步改为整体移除 sysfs 目录，
并在 `hide_module=1` 时静默模块自身日志；该构建已通过编译和 manifest 校验，
并已在 PJZ110 上完成最终 Release 的冷启动验证。

## 挂载审计

只读挂载审计模块及其测试工具位于独立目录
[`kernel_audit/`](../kernel_audit/README.md)。构建、事件 ABI、测试工具和加载
说明见该目录 README；`neozygisk_mnt_audit.ko` 不随 Release 打包。

## Proc 接口

### 隐蔽控制通道（prctl + anon_inode）

`neozygisk_kernel.ko` 不在 `/proc`、`/sys`、`/dev` 或 Netlink 创建任何静态节点，而是通过
`security_task_prctl` kprobe + `TWA_RESUME` `task_work` 提供 root-only 的 `prctl`
控制面（定义在 `neozygisk_ctl_uapi.h`）：

| Target (`nz_ctl_target`) | 真实用途 |
| --- | --- |
| `NZ_CTL_TARGET_LIFECYCLE` | lifecycle 只读状态查询与 `on/off/clear/track/untrack` 控制；事件流通过 `NZ_CTL_CMD_OPEN_LIFECYCLE` 返回的 `anon_inode` 匿名 FD 读取并接入 `epoll`。 |
| `NZ_CTL_TARGET_PATH_HIDE` | path_hide 状态查询与 `on/off/refresh/add_path/del_path` 控制。 |
| `NZ_CTL_TARGET_MNT_GUARD` | mnt_guard 状态查询（`patched/normalize/takeover` 等）与 App Profile `exempt/enforce/clean_pid/policy_ready` 控制。 |
| `NZ_CTL_TARGET_VMA_HIDE` | vma_hide 状态查询与规则增删控制。 |
| `NZ_CTL_TARGET_FD_HIDE` | fd_hide 状态查询与规则/peercred 控制。 |

`zygisk-ptrace` 提供了 `kernel-ping` 与 `kernel-status` 子命令，供脚本和 WebUI
查询内核状态；`zygiskd` 则直接通过 `kernel_ctl`（`prctl`）与内核通信。

`neozygisk_mnt_audit.ko` 是独立调试模块（源码在 `kernel_audit/`），仍使用自己的
`/proc/neozygisk_mnt_audit` 入口。

## 构建

在 Ubuntu 开发机（`~/linux-6.6.118` 已 `modules_prepare`）：

```sh
make -C ~/linux-6.6.118 M=$(pwd) ARCH=arm64 \
  CC=clang-18 LD=ld.lld-18 AR=llvm-ar-18 NM=llvm-nm-18 \
  OBJCOPY=llvm-objcopy-18 OBJDUMP=llvm-objdump-18 STRIP=llvm-strip-18 \
  WERROR=0 modules
```

本目录与 `kernel_audit/` 的 Makefile 都引用内核私有头 `fs/mount.h`，并加了
`-I$(srctree)/fs`。升级内核时要重新核对相关私有结构。

发布产物目录还包含构建清单和许可证声明（`.ko` 由本地构建产生，不提交到仓库）：

```text
prebuilt/arm64/5.15-android13-8/{build-manifest.json,NOTICE,neozygisk_kernel.ko}
prebuilt/arm64/6.6-android15-8/{build-manifest.json,NOTICE,neozygisk_kernel.ko}
```

`build-manifest.json` 固定记录 `source_revision`、`kernel_release`、
`kernel_revision`、`config_sha256`、`symvers_sha256`、`toolchain`、
`elf_arch`、`module_abi_version`、`ko_sha256` 和 `supported_events`。
其中 `config_sha256` 是实际构建输入 `.config`。
`module_abi_version` 使用 Android KMI
版本（例如 `6.6-android15-8`），模块自身的 `MODULE_VERSION` 另记为
`module_version`。

构建清单可用下面的命令校验；它会核对固定字段、字段间一致性、`.ko`/日志/
NOTICE 哈希、ELF 架构和 `vermagic`：

```powershell
pwsh -NoProfile -File kernel_module/tests/verify_build_manifest.ps1
```

## 路径隐藏

`neozygisk_kernel.ko path_hide=1` 用 `vfs_getattr` / `inode_permission` kretprobe 按 inode
匹配目标路径，并在 `arm64` 上补充 `__arm64_sys_newfstatat` / `__arm64_sys_statx` syscall kretprobe
以覆盖 LTO 内联 VFS 路径的场景。对 `uid >= 10000` 的调用者把匹配路径的 `stat` / `lstat` /
`statx` / `fstatat` 返回值改写成 `-ENOENT`（并清零用户态缓冲区防止元数据泄露），`uid 0` 和
`uid 1000` 保持可见。

syscall 补充探针通过运行时解析的 `strncpy_from_user_nofault` / `copy_from_user_nofault`
与 `copy_to_user_nofault` 在原子上下文安全读取并清理用户态缓冲区，避免跨页缺页风险。

模块参数本身的默认值与发布配置 `kernel-modules.conf` 的默认值均为 `path_hide=0`
（工作目录位于 `0770 system:system` 的 `/data/system_de/neozygisk`，通常无需额外 VFS 隐藏）。
需要时可在 `kernel-modules.conf` 中设为 `path_hide=1` 或手动 `insmod` 传入：

```sh
insmod neozygisk_kernel.ko path_hide=1
zygisk-ptrace64 kernel-status
rmmod neozygisk_kernel
```

上面的 `rmmod` 仅适用于 `hide_module=0`。发布配置 `hide_module=1` 时没有运行时
unhide/unload 入口，更新或卸载依赖冷重启。

已在 arm64 真机（Android 17 / stock 内核）实测：app uid 的 `stat` 返回 `ENOENT`，
root 保持可见，DuckDetector 的 `NeoZygisk directory` 告警消失。

`target_path` 默认 `/data/system_de/neozygisk`，只能在加载时指定：

```sh
insmod neozygisk_kernel.ko path_hide=1 target_path=/data/system_de/neozygisk
```

验证工具：

```sh
aarch64-linux-gnu-gcc -static -O2 -o path_hide_probe tests/path_hide_probe.c
```

分别以 root、system（uid 1000）和普通 app uid 运行 `path_hide_probe`，可对比
`stat` / `lstat` / `fstatat` / `statx` 四种调用的可见性。

状态口字段：

```text
state=resolved|waiting
enabled=0|1
path=<target>
resolved=0|1
hidden=<vfs_getattr 覆盖次数>
allowed=<uid < 10000 放行次数>
errors=<原调用失败次数>
refresh_failures=<解析失败次数>
last_errno=<最近错误>
min_uid=10000
abi=1
```

目录在加载时不存在会在后台每秒重试，最多 60 次；目录被删除重建后 inode 会变化，
需要 `echo refresh` 或重新加载模块。

限制：

- 只覆盖 `stat` 家族；`access()`、`readdir` / `getdents64` 不处理。
- `path_hide=0` 时 feature 不初始化，也不注册 VFS 探针。
- 该模块只改变特定调用者的返回值，不修改文件内容，也不改 SELinux 策略。

## 生命周期事件

`neozygisk_kernel.ko lifecycle=1` 挂 `sched_process_fork`、`sched_process_exec` 和
`sched_process_free`，把固定 336 字节的事件写入环形缓冲，并通过 `prctl`
获取的 `anon_inode` 匿名 FD 暴露给用户态。该匿名 FD 支持 `poll()`，monitor
会把它加入自己的 epoll 循环；模块不在时 monitor 安静回退到原有的
250ms / 1s / 10s 轮询恢复。

事件 ABI 1：

```text
magic=0x4e5a4c45 version=1 size=336
type=1 fork | type=2 exec | type=3 exit
seq ts_ns pid tgid ppid old_pid uid gid comm parent_comm filename
```

过滤策略：

- `fork`：只上报 `init`（pid 1）和 `stub_zygote` 的子进程。zygote 自己的 app fork
  不进入事件流，避免把每个应用进程都变成第二条注入路径。
- `exec`：只上报 `/system/bin/zygote*`、`stub_zygote`、`app_zygote`。
- `exit`：只上报曾经被标记为 zygote 的 pid。
- `track_zygote_forks=1` 时额外上报已跟踪 zygote 的 fork，仅用于异常 boot 链诊断。

加载与查看：

```sh
insmod neozygisk_kernel.ko lifecycle=1 path_hide=1
zygisk-ptrace64 kernel-status
rmmod neozygisk_kernel
```

同样地，只有 `hide_module=0` 时才能直接 `rmmod`；发布配置需要冷重启。

控制命令通过 `NZ_CTL_CMD_WRITE_CMD`（或向匿名 FD 写入）下发：

```text
on
off
clear
track <pid>
untrack <pid>
```

monitor 在 init 已 detach 时收到 init fork 事件，会先判断是否真的处于 zygote
丢失/重挂窗口：只有稳态跟踪到 zygote 消失、rearm 已排队，或 zygote 状态为
needs-restart 时，才对仍指向 `/system/bin/init` 或 `stub_zygote` 的子进程执行
`PTRACE_SEIZE(child, PTRACE_O_TRACEFORK | PTRACE_O_TRACEEXEC)`；如果已经 exec 或
seize 失败，就交给现有稳态扫描/rearm。普通 init 服务（例如 ColorOS 的
`wifisar`）的 fork 会被忽略，避免抢占服务启动或吞掉 init 对 oneshot 子进程的
SIGCHLD 回收。

模块需要在 monitor 启动前加载（例如 KernelSU 的 `post-fs-data`）；monitor 只在
启动时打开一次事件源。晚加载需要先 `zygisk-ptrace64 ctl exit` 再重新启动 monitor。

已在 arm64 真机（Android 17 / stock 内核）实测：init fork 在 exec 前被收养，zygote64 重启后
`TracerPid=0` 且模块挂载为 0；zygote_next 重启后回到 `cleaned`。

限制：

- 事件是 best-effort；fork 到用户态 wakeup 之间仍有 µs–ms 延迟。
- 已在 arm64 真机 / stock 内核上实测；其它 OTA 或内核版本需要重新编译并核对 ABI。
- `hide_module` 模块参数默认 `false`；发布配置 `kernel-modules.conf` 当前为
  `hide_module=1`。
- `hide_module=0` 时不隐藏自己，`/proc/modules` 可见。
- `hide_module=1` 采用常驻生命周期：模块状态在 `MODULE_STATE_LIVE` 后切回
  `MODULE_STATE_UNFORMED`，从常规模块列表、`/proc/kallsyms` 和常规
  `find_module()` 路径消失；`module_init` 在返回前用 `kobject_del()` 移除整个
  `/sys/module/<name>`（包括 `initstate`、`parameters`、`taint`、`sections`），
  并设置 `uevent_suppress`，避免 `do_init_module()` 的 `KOBJ_ADD` 和随后的
  `KOBJ_REMOVE` 把模块名送进 uevent/dmesg。该模式没有运行时 unhide/unload
  入口，更新或卸载依赖冷重启。启用前必须重新验证当前内核 ABI。
- `hide_module=1` 时模块自身的 `pr_info` / `pr_warn` / `pr_err` 改走
  `pr_debug`；目标内核未启用 `CONFIG_DYNAMIC_DEBUG`，默认不会写入 dmesg。
  `MODULE_INFO(intree, "Y")` 用来避免模块加载器打印 out-of-tree 警告并设置
  本模块的 OOT taint 位。模块加载器的 audit 记录、KernelSU 的加载路径日志和
  SELinux 对 `.ko` 路径的拒绝日志不属于模块自身日志，仍需在用户态/管理器侧处理。

## 挂载隔离

`mnt_guard=1` 时，模块在 `copy_mnt_ns()` 返回后、namespace 安装前执行：

- 保留底层 `ns->root` 和可见 `/` 的传播状态，所以普通 app root 仍是
  `master:1`，`Zygote next 挂载视图` 的 stock 签名不变。
- 只把其余挂载设为 private，master 集合收敛为 `{1}`，不再出现
  `NativeTest peer group gap: Missing master ID`。
- 新 namespace 还没有用户存储时不改传播，而是挂到 delayed work；等
  `/mnt/user/0/emulated`、`/storage/emulated` 等晚到挂载出现后再补归一化，
  避免 vold 晚到存储被 private 切断。
- 卸载匹配的模块挂载；不修改 SELinux，不改变 root 的显示路径。
- `respect_app_profile=1` 且检测到 KernelSU 时，内核侧不执行模块挂载卸载，只做传播
  归一化（`takeover=0`）；用户态 Clean 路径按 App Profile 的
  `umount_modules`/`allow_su` 决定是否清理。这样既不跨模块调用 KernelSU 的 LKM
  text，也不会让内核绕过 App Profile。

状态查询（通过 `zygisk-ptrace64 kernel-status` 或 `NZ_CTL_TARGET_MNT_GUARD`）：

主要字段：

```text
state=loaded|disabled|error
enabled=0|1
patched=0|1
normalize=0|1
takeover=0|1
unmount_available=0|1
app_profile=userspace|none
require_private_root=0|1
patch_mode=b|ldr|none
patch_words=1|4|0
calls=...
namespaces=...
mounts_privatized=...
mounts_removed=...
normalize_failures=...
residual_mounts=...
unmount_failures=...
unmount_shared_skips=...
unmount_root_skips=...
unmount_locked_skips=...
unmount_overflow=...
dpath_failures=...
unmount_passes=...
skipped_atomic=...
last_root_shared=0|1
skipped_no_storage=...
pending_namespaces=...
deferred_normalized=...
deferred_timeouts=...
deferred_dropped=...
lock_audit=0|1
lock_checks=...
lock_namespace_sem_held=...
lock_namespace_sem_self_held=...
lock_namespace_sem_other_held=...
lock_mount_hash_held=...
lock_last_phase=0|1|2
abi=1
```

`normalize=0` 只保留 patch/trampoline，用于 P0 诊断；发布配置默认
`normalize=1`。已在 arm64 真机 / Android 17 / stock 内核验证：冷启动后内部存储可见，
app 视图 `masters={1}`，DuckDetector 的 `Missing master ID` 与跨进程挂载差异消失。

`pending_namespaces` 表示还没有看到用户存储、正在重试的 namespace。worker 每秒
重试一次：存储出现后立即归一化；namespace 已经死亡（只剩模块持有的引用）时计入
`deferred_dropped` 并释放引用；仍存活但 24 小时没有存储的极端情况才计入
`deferred_timeouts`。因此普通锁屏超过 60 秒不会再把 app namespace 丢成旧视图。

### 模块挂载过滤（§5.2）

`normalize=1` 时，guard 在新 namespace 安装前做两件事：

1. 保留底层 root 与可见 `/` 的传播状态，其余挂载设为 private；
2. 按用户态同一套谓词匹配模块挂载并卸载：
   - root 以 `/adb/modules` 开头；
   - mount point 以 `/data/adb/modules` 开头；
   - source 为 `KSU` / `magisk` / `APatch`；
   - KernelSU loop 设备 source。

实现上没有直接调用 `path_umount()`：它内部的 `check_mnt()` 要求
`mnt->mnt_ns == current->nsproxy->mnt_ns`，而 `copy_mnt_ns()` 返回时新 namespace
尚未安装，直接调用必然失败。guard 改为解析并调用内核内部的 `umount_tree()`，
再用 `namespace_unlock()` 完成 `namespace_sem` 释放与延迟 `mntput()`；两者任一个
不可解析时自动退回 normalization-only，`takeover=0`，用户态 Clean 继续负责卸载。

安全条件：

- 只卸载非 root、已 private、未 `MNT_LOCKED` 的候选；
- 不做“shared root 上卸载 root”的操作；strict 审核可设
  `require_private_root=1`，此时 root 不是 private 就跳过整轮并保持
  `takeover=0`；
- `d_path` 失败、共享挂载、root、locked、候选溢出分别计数；
- `umount_tree()`/`namespace_unlock()` 只在进程上下文调用，`in_atomic()` 时跳过并
  计入 `skipped_atomic`。

KernelSU App Profile 策略：

- `respect_app_profile=1` 时，guard 通过 `ksu_uid_should_umount`/`ksu_handle_umount`
  或显式 `root_manager=KSU` 识别 KernelSU。识别到后不再执行内核卸载，状态为
  `app_profile=userspace`、`takeover=0`。
- 用户态 Clean 路径本来就在每个 App 上查询 `uid_should_umount`；关闭 App Profile
  “umount modules” 的 App 不再触发 zygote 全局清理，也不会进入 Clean namespace。
- `respect_app_profile=0` 可恢复旧的“所有新 namespace 都过滤”行为，仅用于联调。

### 16 字节 hook 回退（§10）

优先写 4 字节 `B`。若目标距离超出 ±128 MB，或 4 字节 trampoline 无法构建，则检查
前 4 条指令都可安全搬移后，写：

```text
ldr x16, #8
br  x16
.quad nz_guard_copy_mnt_ns
```

同时保存/恢复完整的 4 个字。trampoline 复制原 prologue 的 4 条指令，再跳回
`copy_mnt_ns+16`。`force_b16=1` 可强制走这条路径做 POC；`patch_mode` 和
`patch_words` 会写入 status。

### vermagic 与 CRC

Linux 6.6 的 `same_magic()` 在模块带 CRC 时只比较 vermagic 第一个空格之后的部分，
因此 `ge1b` 与 stock 内核的 commit 前缀不参与加载判断。设备能加载的关键是已用符号
CRC 匹配；当前 prebuilt 与已加载的 LKM_Neko 的 `module_layout` CRC 都是
`0x4E276F37`。manifest 记录 `module_layout_crc`，校验脚本会从 `__versions`
重新解析并比对。

### POC 锁状态

`lock_audit=1` 时，wrapper 在调用原函数前和返回后分别检查
`namespace_sem`、`mount_lock` 是否被持有，并记录：

```text
lock_checks
lock_namespace_sem_held
lock_namespace_sem_self_held
lock_namespace_sem_other_held
lock_mount_hash_held
lock_last_phase   # 1=entry, 2=return
```

目标内核没有 lockdep。`namespace_sem` 通过 owner 指针区分“当前任务持有”和
“其它任务并发持有”；只有 self-held 且 `hide_module=0` 才 `WARN_ONCE`，
`hide_module=1` 时该提示降为 `pr_debug`。`mount_lock` 只能做
保守的“任一持有者”检查，因此只累计 `lock_mount_hash_held`，不再发出
`WARN_ONCE`，避免并发持有者污染启动日志。POC 建议：

```sh
insmod neozygisk_kernel.ko lifecycle=0 path_hide=0 mnt_guard=1 normalize=0 \
  force_b16=1 lock_audit=1
```

随后读取 status，并做 100 次 `unshare(CLONE_NEWNS)`；确认 `lock_*_held` 在
`phase=2` 没有增长后再打开 `normalize=1`。

### 用户态分工

`zygiskd` 启动时通过 `kernel_ctl` 查询 `NZ_CTL_TARGET_MNT_GUARD` 状态，并把两项能力通过
`GetCapabilities` 传给 loader：

- guard 已加载且 patch 成功：`KERNEL_MNT_GUARD`。
- guard 声明自己已经接管挂载清理：`KERNEL_MNT_GUARD_TAKEOVER`。

loader 只有在收到 `KERNEL_MNT_GUARD_TAKEOVER` 时才跳过 zygote 原地卸载、Clean
namespace 捕获和 app specialization 的 Clean FD；否则完全保留现有用户态路径。
这样 Guard 与 userspace Clean 可以共存，也不会在 `unmount_available=0` 的
normalization-only guard 上误删 fallback。

开关在 `kernel-modules.conf`：

```text
userspace_cleanup=auto
```

- `auto`：仅当内核 status 明确声明 takeover 时跳过用户态 Clean。
- `userspace`：始终保留用户态 Clean/CleanNamespace。
- `kernel`：guard 加载时强制跳过用户态 Clean，仅用于联调或已经真正卸载模块挂载
  的内核。若 `unmount_available=0` 或 `require_private_root=1` 使内核不声明
  takeover，强制 `kernel` 会让模块挂载保持可见。

`zygiskd` 在启动时读取该值，修改后需要重启设备或重新启动 daemon 才能生效。
手动联调时也可以用 `NZ_MNT_GUARD_USERSPACE` 环境变量覆盖配置文件。

WebUI 的 “Kernel modules” 卡片新增 “Mount guard” 行，通过 `zygisk-ptrace kernel-status`
读取内核状态，显示 guard 状态以及 `patched`、`normalize`、
namespace/privatized/failure/residual 计数。

## 打包

打包前需要先在 `kernel_module/prebuilt/arm64/<kmi>/` 放好本地构建的
`neozygisk_kernel.ko`；`module/build.gradle.kts` 会把它打进 Release/Debug ZIP 的
`kernel/arm64/<kmi>/`，并自动生成 `.sha256`。安装脚本按运行内核的 Android KMI
提取对应文件；
`post-fs-data.sh` 只加载一次运行时模块：

`post-fs-data.sh` 在加载前会调用 `zygisk-ptrace kernel-ping` 并检查 `/proc/modules`。
同一启动周期内再次执行时跳过重复 `insmod`，避免隐藏模块的
`MODULE_STATE_UNFORMED` 状态让内核加载器等待同名模块完成初始化。

1. `neozygisk_kernel.ko lifecycle=1 path_hide=0 mnt_guard=1 hide_module=1`
2. 启动 monitor（`stage post-fs-data`）

开关在模块目录的 `kernel-modules.conf`：

```text
lifecycle=1
path_hide=0
mnt_guard=1
hide_module=1
userspace_cleanup=auto
```

`lifecycle/path_hide/mnt_guard` 的 `0` 表示对应 feature 不初始化；
`hide_module=0` 表示模块保持可见。`mnt_guard=1` 和 `hide_module=1` 已是发布
默认值（`path_hide` 默认为 `0`）；需要修改时调整配置并冷启动。
加载失败只写 log，不阻断启动；内核不支持时 monitor 会自动回退到用户态轮询，
路径隐藏也保持关闭。

## Release 构建状态

2026-12-08 在 OnePlus PJZ110 / Linux `6.6.118-android15-8` 上完成了以下两版
历史 Release 的冷启动验证。

```text
ZIP: NeoZygisk-v2.4-328-1c63b24-release.zip
SHA256: 5AC32585F7BAF294C016015DEB5703E0F420F10ADA499FFB674C7E31C2EDF03F
KO SHA256: 4A1C4BDE0A7E823475A4ABA1B9912258C204BDA837676F6BDA058935544DA5D9
```

```text
ZIP: NeoZygisk-v2.4-328-1c63b24-release.zip
SHA256: BB74B14F820E508CF02DF2822E81853924A406E4941A686EB0501BBB3049847F
KO SHA256: 9F9797E9DE72227AF20B5BDCADAC8C9C12B8BCCC3F7416332BF3466EE84C4AD6
```

```text
ZIP: NeoZygisk-v2.4-329-d926cd5-release.zip
SHA256: 9A1C2D54FDB8E5A5F06CD3FED8776AAA7DD31316AF6654870A23B81C0C27D2CC
KO SHA256: 20017B5377785CFB2219D6F9440EEE1EC00D5172A94D35C652B57B6DDCE5A6B5
```

这些构建使用不同版本名或同名 ZIP，按 SHA256 区分。最后一版
`NeoZygisk-v2.4-329-d926cd5-release.zip` 已在 PJZ110 上安装并冷启动验证：
模块未出现在 `/proc/modules`、`/sys/module`，monitor 为 tracing/injected/running，
`mnt_guard` 为 `patched=1 normalize=1 takeover=1`，app UID 的 `stat` 返回 `ENOENT`。

### sysfs / dmesg 强化

- `hide_module=1` 在 `module_init` 返回前调用 `kobject_del()`，整个
  `/sys/module/<name>` 目录（含 `initstate`、`parameters`、`taint`、
  `sections`）被移除。
- 同一路径设置 `kobj->uevent_suppress = 1`，`do_init_module()` 随后的
  `KOBJ_ADD` 被丢弃；因为 `KOBJ_ADD` 没有发出，`kobject_del()` 也不会补发
  `KOBJ_REMOVE`。
- `hide_module=1` 时模块自身的普通日志走 `pr_debug`；目标内核未启用
  `CONFIG_DYNAMIC_DEBUG`，默认不会进入 dmesg。`MODULE_INFO(intree, "Y")`
  避免 loader 打印 out-of-tree 警告并设置本模块的 OOT taint 位。

### 5.15 不兼容内核回退验证

2026-12-08 在 Android 16 / Linux
`5.15.180-android13-8-o-01174` 上测试同日的 Release，内核模块因 KMI 不兼容拒绝加载。

```text
neozygisk_kernel: disagrees about version of symbol module_layout
```

模块加载失败后，用户态继续运行。

- `zygisk-ptrace64 status --raw` 报告
  `monitor: tracing (init detached)`、`zygote64: injected`、
  `daemon64: running`。
- 启动普通应用成功；mountprobe 以 app uid 运行，报告 `module_mounts=0`，
  说明 userspace mount cleanup 回退生效。
- 内核 lifecycle 事件源缺失时 monitor 使用轮询恢复路径。
- 不涉及内核辅助能力的功能正常；`path_hide` 和 `mnt_guard` 在这台设备上
  不可用，这是 KMI 不兼容下的预期降级，不是用户态故障。
