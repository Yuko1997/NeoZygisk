# NeoZygisk mount audit LKM

独立、只读的挂载审计模块：`neozygisk_mnt_audit.ko`。用于开发与验证，不随
Release 打包。

## 挂载审计

用 kretprobe 观察以下内核符号的返回值，把事件写入固定环形缓冲，通过
`/proc/neozygisk_mnt_audit` 读取：

- `path_mount()` / `path_umount()`
- `__arm64_sys_move_mount()` / `__arm64_sys_fsmount()`
- `__arm64_sys_open_tree()` / `__arm64_sys_mount_setattr()`

模块只记录事件，不修改任何 mount namespace，也不持有或转发 namespace FD。
该调试模块使用独立 proc 文件，入口不属于 `/proc/soc_info` 目录。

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
高并发写入时最多重试 8 次，仍不一致则退回持写锁复制并标记
`snapshot_incomplete=1`。

## 构建

在 Ubuntu 开发机（`~/linux-6.6.118` 已 `modules_prepare`），从本目录执行：

```sh
make -C ~/linux-6.6.118 M=$(pwd) ARCH=arm64 \
  CC=clang-18 LD=ld.lld-18 AR=llvm-ar-18 NM=llvm-nm-18 \
  OBJCOPY=llvm-objcopy-18 OBJDUMP=llvm-objdump-18 STRIP=llvm-strip-18 \
  WERROR=0 modules
```

`mnt_namespace` 的 `ns.inum` 需要内核私有头 `fs/mount.h`，Makefile 已加
`-I$(srctree)/fs`。升级内核时要重新核对这个私有结构。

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
