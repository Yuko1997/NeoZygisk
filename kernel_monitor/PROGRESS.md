# ArgusDroid 开发进度

> 日期：2026-12-09  
> 目录：`kernel_monitor/`  
> 当前状态：P0 基线 + P1 核心链路代码已落地；内核编译、ABI 测试和 Rust 工具测试已通过；真实设备运行时验证尚未执行。

---

## 1. 总体结论

本轮已完成：

- M0/M1 的独立内核模块骨架。
- P0 的 ring、控制面、生命周期、raw syscall、过滤和动作分类。
- P1 的 semantic kretprobe、Binder metadata、`CAP_BUF` 内容捕获。
- 用户态进程/路径/mount/package 富化。
- 可选 SQLite 存储。

本轮未完成：

- `CAP_ARGV`、`CAP_ENV`、`CAP_STACK` 的内核 TLV。
- Binder Parcel 解析和准确 handle 关联。
- 完整规则引擎、findings/counters 写入。
- 可选 Zygisk/LSPosed Agent。
- 真实设备上的 `insmod`、semantic probe 注册和设备冒烟。

当前代码没有提交、没有 push；没有修改 `.gitignore`。

---

## 2. 已落地能力

### 2.1 P0 基线

| 能力 | 状态 |
| --- | --- |
| 独立 `argusdroid.o` / `argusdroid.ko` | 已完成 |
| 96 字节事件头 + ABI 常量 | 已完成 |
| per-CPU ring、slot、drop 统计 | 已完成 |
| `/proc/argusdroid` 单 reader 二进制流 | 已完成 |
| `/proc/argusdroid_ctl` reset/start/stop/clear/stats | 已完成 |
| UID/PID/event/action/syscall/path/rate/sample 过滤 | 已完成 |
| `sched_process_fork/exec/free` | 已完成 |
| `raw_syscalls/sys_enter/sys_exit` 合并 | 已完成 |
| FILE/PROC/NET/MEM/IPC/KERNEL/SEC 等动作分类 | 已完成已实现子集 |
| PATH/SOCKADDR TLV | 已完成 |

### 2.2 P1 semantic kprobe

`src/argus_semantic.c` 注册以下 kretprobe，注册失败只增加 `probe_fail`，不阻断 `start`：

| 符号 | 产生事件 |
| --- | --- |
| `security_file_open` | `FILE_OPEN` semantic |
| `security_mmap_file` | `FILE_MMAP` semantic |
| `security_bprm_check` | `EXEC_IMAGE` semantic |
| `security_ptrace_access_check` | `PROC_PTRACE` |
| `security_task_kill` | `PROC_KILL` |
| `security_socket_connect` | `NET_CONNECT` |

semantic 事件使用 `ARGUS_EVF_SEMANTIC` 标志，用户态按该标志选择专用 payload。

### 2.3 Binder metadata

- 注册 `binder_transaction` tracepoint。
- 记录 `debug_id`、`code`、`flags`、`reply`、`to_proc`、`to_thread`。
- `target_handle` 当前取 target node 的 debug id，不是最终 Binder handle；P2 再做 handle/Parcel 关联。

### 2.4 内容捕获

已支持：

- 文件：`read`、`write`、`pread64`、`pwrite64`、`readv`、`writev`、`preadv/pwritev`。
- 网络：`sendto`、`recvfrom`、`sendmsg`、`recvmsg`。

实现方式：

- 写方向在 syscall entry 复制用户缓冲区。
- 读方向在 syscall exit 按实际返回长度复制。
- 使用 per-CPU 大 scratch，避免把 4 KiB 内容塞进内核栈。
- 内容上限根据当前 `slot_size` 动态截断，并设置 `ARGUS_EVF_TRUNCATED` / `ARGUS_EVF_FAULT`。
- 32 位 compat 进程当前不做内容解码，只保留兼容标记。

已知 ABI 细节：

- `ARGUS_TLV_BUF` 的 `len` 遵守 4 字节对齐，因此内容尾部的实际长度可能被 1–3 字节 padding 影响；后续应增加显式内容长度或调整 TLV 长度语义。

### 2.5 用户态富化

`tools/argusd/src/enrich.rs` 提供：

- 进程信息：starttime、ppid、uid、gid、comm、exe、SELinux、mount namespace、Seccomp、NoNewPrivs、cmdline。
- 路径还原：绝对路径直接使用；相对路径结合 `/proc/<pid>/cwd` 或 `/proc/<pid>/fd/<dirfd>`。
- mountinfo 解析和 mnt_id 映射。
- `/data/system/packages.list` 的 UID -> package 映射。
- 进程缓存 2 秒刷新，缓存上限 1024。

限制：

- 路径规范化只做词法 `.`/`..`，不跟随符号链接。
- 进程缓存当前以 tgid 为键，starttime 只用于事件字段；PID 复用极端窗口内仍可能误归因。

### 2.6 SQLite

`tools/argusd/src/storage.rs` 使用 `rusqlite` bundled 版本：

- 已建表：`sessions`、`processes`、`events`、`findings`、`counters`、`event_blobs`。
- 已写入：sessions、processes、events、event_blobs。
- 未填充：findings、counters。
- WAL + `synchronous=NORMAL`，每 64 条事件提交一次。

---

## 3. 关键文件

| 路径 | 作用 |
| --- | --- |
| `include/uapi/argusdroid.h` | 事件 ABI、动作 ID、flags、TLV、payload |
| `src/argus_main.c` | 模块生命周期、配置、proc 控制面、统计展示 |
| `src/argus_ring.c` | per-CPU ring、emit、read、poll |
| `src/argus_filter.c` | UID/PID/event/action/syscall/path/rate/sample |
| `src/argus_proc.c` | sched 生命周期 tracepoint |
| `src/argus_syscall.c` | raw syscall 状态机、动作分类、内容捕获 |
| `src/argus_semantic.c` | P1 LSM kretprobe、Binder tracepoint |
| `src/argus_scratch.c` | per-CPU 大 TLV/内容 scratch |
| `src/argus_path.c` | nofault 用户指针、TLV |
| `tools/argus-abi/src/lib.rs` | Rust ABI 解码、semantic payload、base64 |
| `tools/argusd/src/main.rs` | 事件读取、NDJSON/SQLite 输出 |
| `tools/argusd/src/enrich.rs` | 进程、路径、mount、package 富化 |
| `tools/argusd/src/storage.rs` | SQLite schema 和写入 |
| `tools/argusctl/src/main.rs` | 配置、启动、停止、动作列表 |

---

## 4. 验证结果

### 4.1 内核

- 构建机：Ubuntu，Linux `6.6.118` headers。
- 工具链：`clang-18` / `ld.lld-18` / arm64。
- clean rebuild：成功。
- `modinfo`：
  - `vermagic: 6.6.118-android15-8-<build>-4k SMP preempt mod_unload modversions aarch64`（build 哈希已脱敏）
  - `depends:` 为空。
- 未定义符号检查：没有 `zygisk` / `neozygisk` 符号。
- `make test-abi`：通过。

### 4.2 Rust

- `cargo test --workspace`：通过。
  - `argus-abi`：13 个测试。
  - `argusd`：2 个测试（路径规范化、SQLite 写入）。
- `cargo clippy --workspace --all-targets -- -D warnings`：通过。
- NDK `aarch64-linux-android` 交叉编译：通过。
- 产物为 AArch64 ELF；`argusd` 动态依赖为 `libdl/libm/libc`，SQLite 为 bundled，无额外 SQLite 动态库。

### 4.3 未验证

- `adb devices` 当前为空，未执行真实设备 `insmod`。
- semantic kprobe 能否在目标机上全部注册，需要看 `/proc/argusdroid_ctl` 的 `probe_fail`。
- Binder tracepoint 是否在当前 vendor kernel 暴露，需要在设备上确认。
- 内容捕获、SQLite 写入、路径解析准确率未做设备侧测量。

---

## 5. 可验收产物

当前本地构建目录 `kernel_monitor/build/`：

| 文件 | 大小 |
| --- | --- |
| `argusdroid.ko` | 976,888 bytes |
| `argusd` | 2,246,824 bytes |
| `argusctl` | 401,456 bytes |

`argusdroid.ko` SHA256：

```text
0948DCEBC636C6CC357936A0CBC3970ACA7273122AB50696AF98B2BBFC4D7342
```

`build/` 由仓库 `.gitignore` 忽略，不会进入提交。

---

## 6. 验收步骤

详细步骤见 `tests/device-smoke.md`。最小流程：

```sh
adb push build/argusdroid.ko /data/local/tmp/
adb push build/argusd /data/local/tmp/
adb push build/argusctl /data/local/tmp/

adb shell su -c 'insmod /data/local/tmp/argusdroid.ko ring_slots=256 slot_size=8192'
adb shell su -c 'cat /proc/argusdroid_ctl'

adb shell su -c '/data/local/tmp/argusctl --ctl /proc/argusdroid_ctl start \
  --uids 10123 \
  --events exec,file,proc,net,ipc,mem,kernel,sec,behavior,syscall \
  --actions default \
  --syscalls default \
  --profile full \
  --rate 5000'

adb shell su -c 'nohup /data/local/tmp/argusd \
  --stream /proc/argusdroid \
  --out /data/local/tmp/argusdroid.ndjson \
  --sqlite /data/local/tmp/argusdroid.db \
  >/data/local/tmp/argusd.log 2>&1 &'
```

重点检查：

1. `argusctl status` 的 `probe_fail`、`buf_truncated`、`buf_failed`。
2. semantic 事件是否带 `ARGUS_EVF_SEMANTIC`。
3. Binder 调用是否产生 `IPC_BINDER_TX` / `IPC_BINDER_REPLY`。
4. `read`/`write`/`sendto`/`recvfrom` 是否带 `ARGUS_TLV_BUF`。
5. SQLite 的 `events`、`processes`、`event_blobs` 是否有数据。
6. 重复 `start`、运行中改配置、第二个 reader、`rmmod` busy 等负向行为。

---

## 7. 下一步建议

按优先级：

1. **设备侧 smoke test**：先确认 semantic/Binder 注册和 P0 不回归。
2. **修复 BUF TLV 实际长度**：为二进制内容增加显式长度或调整 TLV 长度语义。
3. **CAP_ARGV / CAP_ENV / CAP_STACK**：在 exec 入口保存 argv/env，栈需要独立的有界采样策略。
4. **Binder handle/parcel**：P2 再做 `target_handle` 修正和 Parcel 解析。
5. **规则引擎与 findings/counters**：补内置 root/injection 规则和 counters 落库。
6. **Agent**：独立 Zygisk/LSPosed 模块，不并入 `kernel_monitor` 内核构建。

---

## 8. 备注

- 本轮没有修改 `.gitignore`；当前主工作区仍保留用户原有的忽略规则。
- 本地提交已生成，未执行 `git push`。
- 2026-12-09 已在一台 Android 15 GKI 测试设备完成加载、采集和负向验证，详见第 9 节。

---

## 9. 设备验证（2026-12-09）

- 设备：Android 15 GKI 测试设备（`6.6.118-android15-8-<build>-4k`，build 哈希已脱敏），已 root。
- 加载参数：`ring_slots=512 slot_size=8192`；`insmod`、控制面和卸载均正常。
- 修复的实机阻塞：
  - `argus_scratch` 从静态 `DEFINE_PER_CPU` 改为 `alloc_percpu`，避免模块静态 percpu 段超出 reserved 池。
  - `copy_from_user_nofault` 在目标 GKI 未导出，改用 `pagefault_disable()` + `__arch_copy_from_user()`。
  - `argus_parse_hex_mask()` 的 nibble 顺序与用户态 `syscall_mask_hex()` 不一致，已修正；此前只有 `readlinkat` 等少数位碰巧命中。
  - 读路径的 256 KiB bounce buffer 改用 `kvmalloc/kvfree`，消除 `warn_alloc`。
- 采集结果（测试 App，UID `10xxx`，默认掩码）：
  - 8720 条 NDJSON 事件；`IPC_BINDER_TX=1184`，`FILE_READ=678`，`FILE_WRITE=219`，`BUF TLV=890`。
  - `probe_fail=0`，`buf_failed=0`。
  - 单独 `read,write` 掩码验证：`FILE_READ=36`、`FILE_WRITE=14`、`BUF TLV=40`。
  - SQLite：`sessions=1`、`processes=3`、`events=533`、`event_blobs=23`；`findings/counters` 仍为空。
- 负向行为：重复 `start` 返回 `EBUSY`；第二个 reader 打开 `/proc/argusdroid` 返回 `EBUSY`；reader 打开时 `rmmod` busy；关闭后卸载成功且 proc 文件消失。
- 高负载时 256×8192 ring 会触发 `rate_limited`/`ring_full`；实机建议使用 512+ slots 或收紧过滤。
