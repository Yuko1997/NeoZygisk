# ArgusDroid Kernel Monitor

独立于 NeoZygisk 主线的 Android 行为采集模块。当前代码按 `DESIGN.md` 的 M0/M1/P1 核心链路落地，模块名、proc 文件、ABI 和用户态工具均不带 `zygisk` 命名。

当前实现状态、验证记录、已知边界和验收清单见 `PROGRESS.md`。

## 当前范围

- 独立 `argusdroid.ko` 构建，不引用 `kernel_module/`、`kernel_audit/` 的源文件或符号。
- `/proc/argusdroid` 二进制事件流，单 reader、`poll()`、per-CPU ring。
- `/proc/argusdroid_ctl` 配置、启停、清空和状态查询。
- `sched_process_fork/exec/free` 生命周期事件。
- `raw_syscalls/sys_enter/sys_exit` syscall 合并采集。
- UID/PID、event/action、syscall、路径前缀、采样和速率过滤。
- P0 文件、进程、网络、内存动作分类；路径与 `sockaddr` TLV。
- P1 semantic kretprobe：`security_file_open`、`security_mmap_file`、`security_bprm_check`、`security_ptrace_access_check`、`security_task_kill`、`security_socket_connect`。
- P1 Binder `binder_transaction` metadata（`code/flags/to_proc/to_thread/reply`）。
- P1 Binder 的 `target_handle` 目前来自 tracepoint 的 target node debug id，不是最终 Binder handle；P2 再做 handle/parcel 关联。
- P1 `CAP_BUF` 文件/网络内容捕获，支持 read/write/pread/pwrite/readv/writev/sendto/recvfrom/sendmsg/recvmsg 的已实现子集。
- 用户态进程缓存、cwd/dirfd 路径还原、mountinfo、packages.list 富化。
- `argusd` NDJSON 输出和可选 SQLite 会话/事件/blob 存储，`argusctl` 直接控制 CLI。

尚未实现：`CAP_ARGV`/`CAP_ENV`/`CAP_STACK`、Binder Parcel 解析、完整规则引擎、Agent 和自动加载脚本。SQLite 当前写入 sessions/processes/events/event_blobs；findings/counters 表已建好但尚未填充。当前实现不把未落地的动作伪装成可用。

## 目录

```text
kernel_monitor/
  include/uapi/argusdroid.h   # 用户态 ABI
  src/argus_main.c            # 模块生命周期、控制面
  src/argus_ring.c            # per-CPU ring 与 reader
  src/argus_filter.c          # 过滤、速率、采样
  src/argus_proc.c            # 生命周期 tracepoint
  src/argus_syscall.c         # raw syscall 状态机与动作分类
  src/argus_semantic.c        # P1 LSM kretprobe 与 Binder metadata
  src/argus_scratch.c         # per-CPU 大 TLV/内容 scratch
  src/argus_path.c            # nofault 用户指针、TLV
  src/argus_stats.c           # per-CPU 统计
  src/argus_trace.c           # tracepoint 查找/注册助手
  tools/argus-abi/            # Rust ABI 解码库
  tools/argusd/               # NDJSON/SQLite daemon + enrichment
  tools/argusctl/             # 配置与启动 CLI
  tests/abi_layout_test.c     # host ABI 布局测试
```

## 构建

在 Ubuntu 构建机上使用与目标机匹配的 Android GKI headers：

```sh
make -C ~/linux-6.6.118 M=$(pwd) ARCH=arm64 \
  CC=clang-18 LD=ld.lld-18 AR=llvm-ar-18 NM=llvm-nm-18 \
  OBJCOPY=llvm-objcopy-18 OBJDUMP=llvm-objdump-18 STRIP=llvm-strip-18 \
  WERROR=0 modules
```

Host ABI 布局测试：

```sh
make test-abi
```

Rust 工具测试：

```sh
cd tools
cargo test --workspace
```

有可用测试设备时，按 `tests/device-smoke.md` 执行加载、采集、负向和卸载检查。

Windows 主机使用 NDK 交叉编译 Android arm64 工具：

```powershell
.\tools\build-android.ps1
```

## 手动加载

```sh
adb push argusdroid.ko /data/local/tmp/
adb shell su -c 'insmod /data/local/tmp/argusdroid.ko ring_slots=2048 slot_size=1024'
adb shell su -c 'cat /proc/argusdroid_ctl'
```

模块加载后默认不注册任何 probe，只有 `start` 后才开始采集。

`CAP_BUF` 全量内容模式建议显式使用 8192 字节槽位：

```sh
insmod /data/local/tmp/argusdroid.ko ring_slots=256 slot_size=8192
```

## 最小使用流程

使用 `argusctl` 设置目标 UID、事件、动作和 syscall mask，然后启动：

```sh
argusctl --ctl /proc/argusdroid_ctl start \
  --uids 10123 \
  --events exec,file,proc,net,ipc,mem,kernel,sec,behavior,syscall \
  --actions default \
  --syscalls default \
  --profile full \
  --rate 5000 \
  --sample 1
```

采集事件：

```sh
argusd --stream /proc/argusdroid \
  --out /data/local/tmp/argusdroid.ndjson \
  --sqlite /data/local/tmp/argusdroid.db
```

停止并查看状态：

```sh
argusctl --ctl /proc/argusdroid_ctl stop
argusctl --ctl /proc/argusdroid_ctl status
```

也可以直接向控制面写原始命令：

```sh
su -c 'echo "action on 0x0202" > /proc/argusdroid_ctl'
su -c 'echo "action on 0x0c01" > /proc/argusdroid_ctl'
su -c 'echo "event mask 0x802" > /proc/argusdroid_ctl'
su -c 'echo start > /proc/argusdroid_ctl'
```

## ABI 约定

- 记录头固定 96 字节，`magic=0x41524744`，`abi_version=1`。
- 生命周期事件（`EXEC_*` 和由 exec 派生的 `BEH_SHELL_SPAWN`）使用 `argus_proc_info` 作为 payload。
- syscall 派生动作使用 `argus_syscall_info` payload；P1 semantic 事件设置 `ARGUS_EVF_SEMANTIC`，按动作使用 `argus_file_info`/`argus_mmap_info`/`argus_ptrace_info`/`argus_kill_info`/`argus_socket_info`/`argus_binder_info`。
- `tail_kind=TLV` 时，`tail_len` 是从记录头之后的可变尾总长度。
- 用户态解析器必须按 `action` 选择 payload 大小，再按 `tail_len` 读取尾部；未知动作不会被猜测解析。
- 路径和 `sockaddr` 的捕获受 `CAP_PATH`/`CAP_SOCKADDR` flags 控制；配置了路径前缀时，路径事件会被前缀过滤。
- 内容 TLV 使用 `ARGUS_TLV_BUF`，NDJSON 中按 base64 输出，SQLite 中写入 `event_blobs`。

## 安全边界

本项目是只读分析工具，不提供隐身、拦截或返回值伪造。目标机仍需满足模块签名、SELinux、root manager 和授权测试条件；加载失败时优先看 `dmesg` 和 `/proc/argusdroid_ctl` 的 `probe_fail`。
