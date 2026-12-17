# NeoZygisk mount audit LKM

独立、只读的挂载审计模块：`neozygisk_mnt_audit.ko`。用于开发与验证，不随
Release 打包。

## 审计范围

模块用 kretprobe 观察以下入口，把事件写入固定环形缓冲，通过
`/proc/neozygisk_mnt_audit` 读取：

- `path_mount()` / `path_umount()`
- `__arm64_sys_move_mount()` / `__arm64_sys_fsmount()`
- `__arm64_sys_open_tree()` / `__arm64_sys_mount_setattr()`
- `__arm64_sys_pivot_root()`
- `copy_mnt_ns()`：覆盖 `unshare(CLONE_NEWNS)` 和 `clone(CLONE_NEWNS)`
- `__arm64_sys_setns()`：仅在成功切换到不同的 mount namespace 时记录

模块记录调用者凭据、调用者与目标 namespace、mount id、路径、设备、文件系统
类型和 `mount_setattr` 属性。模块不修改任何 mount namespace，也不持有或转发
namespace FD。`fsmount()`、`open_tree()` 返回的挂载通过临时 `fdget` 读取身份，
读取后立即 `fdput`。

## 事件 ABI

```text
abi_magic=0x4e5a4d41 abi_version=5 record_size=576 max_events=1024
path_max=160 dev_max=64 type_max=32
```

读取首行获取实际 `record_size`、`generation`、缓冲统计和各类 `nmissed`。

每条记录：

```text
seq ts_ns pid tgid uid gid euid egid fsuid fsgid op flags aux usize ret
ns_inode ns_ptr target_ns_inode target_ns_ptr mnt_id mnt_id2
dfd dfd2 fd attr_set attr_clr attr_prop attr_userns_fd str_flags
dev type path path2 comm
```

- `op=1`：`path_mount`，`path` 为挂载点，`dev` 为源/设备，`type` 为文件系统类型；`mnt_id` 是包含该挂载点的父 mount
- `op=2`：`path_umount`，`path` 为卸载点
- `op=3`：`move_mount`，`path`/`path2` 为源/目标，`mnt_id2`/`mnt_id` 为可解析时的源/目标 mount id；普通路径参数下这两个值可能为 -1
- `op=4`：`fsmount`，`path2` 和 `mnt_id` 为返回的匿名挂载
- `op=5`：`open_tree`，`path` 为请求路径，`path2`/`mnt_id` 为返回的挂载
- `op=6`：`mount_setattr`，`attr_set`/`attr_clr`/`attr_prop`/`attr_userns_fd` 为请求属性
- `op=7`：`pivot_root`，`path`/`path2` 为 `new_root`/`put_old`，`mnt_id2`/`mnt_id` 为旧/新根
- `op=8`：新建 mount namespace，`target_ns_inode`/`target_ns_ptr` 指向新 namespace
- `op=9`：切换到不同的 mount namespace，`target_ns_inode`/`target_ns_ptr` 指向新 namespace
- `flags`：入口的 syscall flags 或 mount flags
- `aux`：`fsmount` 的 `ms_flags`，其他操作为 0
- `usize`：`mount_setattr` 的用户结构长度
- `ret`：内核返回值，负数即 errno；`open_tree`/`fsmount` 成功时为 fd
- `ns_inode`/`ns_ptr`：入口时调用者的 mount namespace
- `target_ns_inode`/`target_ns_ptr`：被操作或返回的 mount namespace；匿名 namespace 的 inode 为 0
- `mnt_id`/`mnt_id2`：主要/次要 mount id，`-1` 表示无法解析
- `str_flags`：字符串状态位，见下表
- `-1` 的 `dfd`/`fd` 表示该操作没有对应参数

`str_flags`：

```text
0x0001 path 截断       0x0002 path2 截断
0x0004 dev 截断        0x0008 type 截断
0x0010 mount_attr 读取失败
0x0020 path 读取失败   0x0040 path2 读取失败
0x0080 namespace 无效
```

所有字符串字段在输出时使用八进制转义，换行、空格、反斜杠和制表符不会破坏
行协议。

缓冲上限 1024 条，溢出时覆盖最旧记录并递增 `dropped`。`clear` 会递增
`generation` 并重置 `seq`/`dropped`。读取时只允许一个读者；快照在 `open()`
时复制，最多重试 8 次 seqcount。重试失败时持写锁复制完整快照并标记
`snapshot_fallback=1`。

## 构建

Ubuntu 开发机上的 5.15 目标：

```sh
make -C ~/linux-5.15 M=$(pwd) ARCH=arm64 \
  CC=clang-18 LD=ld.lld-18 AR=llvm-ar-18 NM=llvm-nm-18 \
  OBJCOPY=llvm-objcopy-18 OBJDUMP=llvm-objdump-18 STRIP=llvm-strip-18 \
  WERROR=0 modules
```

6.6.118 目标把 `~/linux-5.15` 换成 `~/linux-6.6.118`。

`mnt_namespace`、`struct mount` 的 `mnt_id`/`mnt_ns` 需要内核私有头
`fs/mount.h`，Makefile 已加 `-I$(srctree)/fs`。升级内核时要重新核对私有结构和
`path_mount`/`path_umount`/`copy_mnt_ns` 符号。

## 测试工具

`tests/mountapi_probe.c` 默认在私有 mount namespace 中测试
`mount`、`mount_setattr`、`move_mount`、`open_tree`、`fsmount` 和 `umount`：

```sh
aarch64-linux-gnu-gcc -static -O2 -Wall -Wextra \
  -o mountapi_probe tests/mountapi_probe.c
```

`--ns` 测试 `unshare(CLONE_NEWNS)`、`setns(0)` 和 `pivot_root`。
`--comm-inject` 把 task comm 设置成 `nz\nfake=1` 后触发 `open_tree`，用于验证
日志转义。`--long-path` 在 160 字节以上的路径上挂载，用于验证路径截断标记。

设备端功能检查：

```sh
adb push mountapi_probe tests/audit_test.sh /data/local/tmp/
adb shell su -c 'chmod 755 /data/local/tmp/mountapi_probe'
adb shell su -c 'sh /data/local/tmp/audit_test.sh'
```

脚本会清空缓冲、执行三类探针、读取 `/proc/neozygisk_mnt_audit`，并检查
ABI v5、op=1..9、路径、设备、属性、匿名 namespace、pivot_root、setns、
comm 转义和长路径截断。

设备端压力检查：

```sh
adb push tests/stress_test.sh /data/local/tmp/
adb shell su -c 'sh /data/local/tmp/stress_test.sh'
```

压力脚本执行 80 次挂载探针和 5 次 namespace 探针，验证环形缓冲覆盖、
`dropped` 递增、各类 `nmissed` 保持 0，以及快照路径正常。

## 加载与读取

```sh
insmod neozygisk_mnt_audit.ko
cat /proc/neozygisk_mnt_audit
echo off > /proc/neozygisk_mnt_audit
echo clear > /proc/neozygisk_mnt_audit
echo on > /proc/neozygisk_mnt_audit
rmmod neozygisk_mnt_audit
```
