# NeoZygisk kernel modules

本目录构建两个模块：

- `neozygisk_kernel.ko`：发布用运行时模块，包含 lifecycle、path_hide、mnt_guard
  三个 feature。
- `neozygisk_mnt_audit.ko`：只读挂载审计，开发/验证用，不随 Release 打包。

lifecycle/path_hide 不修改内核 text。`mnt_guard=1` 会 inline hook `copy_mnt_ns`，
用一个 CFI 签名一致的空壳 trampoline 调用原函数，然后在新 namespace 安装前做
传播归一化和模块挂载过滤。

下面的 H0/H1 结果最初来自拆分模块；单模块合并版已在 arm64 真机完成 2 次冷启动验证：
`/proc/modules` 只剩 `neozygisk_kernel`，path_hide 对 app uid 正常返回 `ENOENT`，
lifecycle 下 `zygote64` 重启后重新注入且模块挂载为 0；DuckDetector 的
`Zygote next 挂载视图` 显示正常。

## 挂载审计

用 kretprobe 观察 `path_mount()` / `path_umount()` 的返回值，把事件写入固定环形
缓冲，通过 `/proc/neozygisk_mnt_audit` 读取。

## 事件 ABI

```text
abi_magic=0x4e5a4d41 abi_version=4 record_size=80 max_events=4096
```

每条记录：

```text
seq ts_ns pid tgid uid gid op flags aux ret ns_inode ns_ptr comm
```

- `op=1`：`path_mount`
- `op=2`：`path_umount`
- `op=3`：`move_mount`
- `op=4`：`fsmount`
- `op=5`：`open_tree`
- `op=6`：`mount_setattr`
- `aux`：`fsmount` 的 `ms_flags` 或 `mount_setattr` 的 `usize`，其他操作为 0
- `ret`：内核返回值，负数即 errno
- `ns_inode`：mount namespace 的 nsfs inode，优先用作关联键
- `ns_ptr`：mount namespace 指针，仅用于同一 boot 内诊断
- 缓冲上限 4096 条，溢出时丢最旧记录并递增 `dropped`

读取时只允许一个读者；读者会拿到打开时的完整环形快照。快照使用 seqcount 重试，
高并发写入时最多重试 8 次，仍不一致则退回持写锁复制并标记 `snapshot_incomplete=1`。

## 构建

在 Ubuntu 开发机（`~/linux-6.6.118` 已 `modules_prepare`）：

```sh
make -C ~/linux-6.6.118 M=$(pwd) ARCH=arm64 \
  CC=clang-18 LD=ld.lld-18 AR=llvm-ar-18 NM=llvm-nm-18 \
  OBJCOPY=llvm-objcopy-18 OBJDUMP=llvm-objdump-18 STRIP=llvm-strip-18 \
  WERROR=0 modules
```

`mnt_namespace` 的 `ns.inum` 需要内核私有头 `fs/mount.h`，Makefile 已加
`-I$(srctree)/fs`。升级内核时要重新核对这个私有结构。

发布产物目录还包含构建清单和许可证声明（`.ko` 由本地构建产生，不提交到仓库）：

```text
prebuilt/arm64/build-manifest.json
prebuilt/arm64/NOTICE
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

## 测试工具

`tests/mountapi_probe.c` 会触发 `move_mount`、`fsmount`、`open_tree` 和
`mount_setattr`：

```sh
aarch64-linux-gnu-gcc -static -O2 -o mountapi_probe tests/mountapi_probe.c
```

推到设备后以 root 运行；它会创建并清理 `/data/local/tmp/nz_api_*`。

## 加载与读取

```sh
insmod neozygisk_mnt_audit.ko
cat /proc/neozygisk_mnt_audit
echo off > /proc/neozygisk_mnt_audit
echo clear > /proc/neozygisk_mnt_audit
echo on > /proc/neozygisk_mnt_audit
rmmod neozygisk_mnt_audit
```

模块只记录事件，不修改任何 mount namespace，也不持有或转发 namespace FD。

## 路径隐藏

`neozygisk_kernel.ko path_hide=1` 用 `vfs_getattr` kretprobe 按 inode 匹配目标路径，对
`uid >= 10000` 的调用者把成功的 `stat` / `lstat` / `statx` / `fstatat` 返回值
改写成 `-ENOENT`。`uid 0` 和 `uid 1000` 保持可见。

因为部分 Android GKI 构建会把 `vfs_getattr()` 内联进 `vfs_statx()`，模块同时注册
`__arm64_sys_newfstatat` 和 `__arm64_sys_statx` 的字符串回退探针。回退探针不可用时
只打印 warning，不影响模块加载。

默认 `path_hide=0`，避免误加载就改变设备行为：

```sh
insmod neozygisk_kernel.ko path_hide=1
cat /proc/neozygisk_path_hide
echo refresh > /proc/neozygisk_path_hide
echo off > /proc/neozygisk_path_hide
rmmod neozygisk_kernel
```

已在 arm64 真机（Android 17 / stock 内核）实测：app uid 的 `stat` 返回 `ENOENT`，
root 保持可见，DuckDetector 的 `NeoZygisk directory` 告警消失。

`target_path` 默认 `/data/system/neozygisk`，只能在加载时指定：

```sh
insmod neozygisk_kernel.ko path_hide=1 target_path=/data/system/neozygisk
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
fallback_hidden=<syscall 回退覆盖次数>
allowed=<uid 0/1000 放行次数>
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
- `path_hide=0` 时 feature 不初始化，也不会创建 `/proc/neozygisk_path_hide`。
- 该模块只改变特定调用者的返回值，不修改文件内容，也不改 SELinux 策略。

## 生命周期事件

`neozygisk_kernel.ko lifecycle=1` 挂 `sched_process_fork`、`sched_process_exec` 和
`sched_process_free`，把固定 336 字节的事件写入
`/proc/neozygisk_lifecycle`。该 proc 文件支持 `poll()`，monitor 会把它加入自己的
epoll 循环；模块不在时 monitor 安静回退到原有的 250ms / 1s / 10s 轮询恢复。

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
cat /proc/neozygisk_lifecycle_status
rmmod neozygisk_kernel
```

控制命令写入 `/proc/neozygisk_lifecycle`：

```text
on
off
clear
track <pid>
untrack <pid>
```

monitor 在 init 已 detach 时收到 init fork 事件，会先检查目标是否仍指向
`/system/bin/init` 或 `stub_zygote`，再 `PTRACE_SEIZE(child, PTRACE_O_TRACEFORK |
PTRACE_O_TRACEEXEC)`；如果已经 exec 或 seize 失败，就交给现有稳态扫描/rearm。

模块需要在 monitor 启动前加载（例如 KernelSU 的 `post-fs-data`）；monitor 只在
启动时打开一次事件源。晚加载需要先 `zygisk-ptrace64 ctl exit` 再重新启动 monitor。

已在 arm64 真机（Android 17 / stock 内核）实测：init fork 在 exec 前被收养，zygote64 重启后
`TracerPid=0` 且模块挂载为 0；zygote_next 重启后回到 `cleaned`。

限制：

- 事件是 best-effort；fork 到用户态 wakeup 之间仍有 µs–ms 延迟。
- 已在 arm64 真机 / stock 内核上实测；其它 OTA 或内核版本需要重新编译并核对 ABI。
- 该模块不隐藏自己，`/proc/modules` 可见；按需再评估 `hidemod`。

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

状态口：

```sh
cat /proc/neozygisk_mnt_guard/status
```

主要字段：

```text
state=loaded|disabled|error
enabled=0|1
patched=0|1
normalize=0|1
takeover=0|1
unmount_available=0|1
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
“其它任务并发持有”；只有 self-held 才 `WARN_ONCE`。`mount_lock` 只能做
保守的“任一持有者”检查，因此只累计 `lock_mount_hash_held`，不再发出
`WARN_ONCE`，避免并发持有者污染启动日志。POC 建议：

```sh
insmod neozygisk_kernel.ko lifecycle=0 path_hide=0 mnt_guard=1 normalize=0 \
  force_b16=1 lock_audit=1
```

随后读取 status，并做 100 次 `unshare(CLONE_NEWNS)`；确认 `lock_*_held` 在
`phase=2` 没有增长后再打开 `normalize=1`。

### 用户态分工

`zygiskd` 启动时读取 `/proc/neozygisk_mnt_guard/status`，并把两项能力通过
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

WebUI 的 “Kernel modules” 卡片新增 “Mount guard” 行，读取
`/proc/neozygisk_mnt_guard/status`，显示 guard 状态以及 `patched`、`normalize`、
namespace/privatized/failure/residual 计数。

## 打包

打包前需要先在 `kernel_module/prebuilt/arm64/` 放好本地构建的
`neozygisk_kernel.ko`；`module/build.gradle.kts` 会把它打进 Release/Debug ZIP 的
`kernel/arm64/`，并自动生成 `.sha256`。安装脚本只在这个文件存在时提取；
`post-fs-data.sh` 只加载一次运行时模块：

1. `neozygisk_kernel.ko lifecycle=1 path_hide=1 mnt_guard=1`
2. 启动 monitor（`stage post-fs-data`）

开关在模块目录的 `kernel-modules.conf`：

```text
lifecycle=1
path_hide=1
mnt_guard=1
userspace_cleanup=auto
```

`0` 表示对应 feature 不初始化。`mnt_guard=1` 已是 P0/P1 验证后的发布默认值；
需要回退时改回 `0` 并冷启动。
加载失败只写 log，不阻断启动；内核不支持时 monitor 会自动回退到用户态轮询，
路径隐藏也保持关闭。
