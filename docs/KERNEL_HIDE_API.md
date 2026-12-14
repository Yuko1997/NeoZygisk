# NeoZygisk 内核隐藏接口接入指南

本文档面向需要在目标进程内主动隐藏自身内存映射（`.so` / `memfd` / 匿名 DEX VMA）或模块路径的 Zygisk 模块开发者。

---

## 1. 架构概览与安全边界

为了避免在 `untrusted_app` SELinux 域直接暴露内核控制面（既会被 SELinux 拦截，也容易被风控探测），NeoZygisk 采用 **“Zygote 域建连 + `zygiskd` Root 代理 + 内核主动规则”** 的三层结构：

1. **探测与建连（`preAppSpecialize`）**：
   - 此时进程仍处于 `zygote` SELinux 域，模块通过 `neozygisk::ProbeHideApi(api)` 探测扩展接口。
   - 若运行在 NeoZygisk 上，调用 `connect_hide()` 向 `zygiskd` 申请一个隐藏通道 `hide_fd`，并通过 `api->exemptFd(hide_fd)` 豁免该描述符。
   - `zygiskd` 在接收请求时通过 `SO_PEERCRED` 锁定调用方真实 `pid`（TGID），后续该 `hide_fd` 上的所有 VMA 操作**仅作用于当前进程**，无法越权操作其他进程。
2. **执行隐藏（`postAppSpecialize` 或后台线程）**：
   - 模块通过 `hide_fd` 发送隐藏指令（支持 VMA 匿名伪装、VMA 整行隐藏、动态路径隐藏）。
   - `zygiskd` 以 root 权限通过 `prctl` 隐蔽控制通道（`neozygisk_ctl_uapi.h`）向内核下发指令：
     - `NZ_CTL_TARGET_VMA_HIDE`（`vma_hide`：`show_map_vma` / `show_smap` kretprobe 视图过滤/伪装）
     - `NZ_CTL_TARGET_PATH_HIDE`（`path_hide`：`vfs_getattr` / `inode_permission` kretprobe 动态路径隐藏）
     - `NZ_CTL_TARGET_FD_HIDE`（`fd_hide`：`proc_fd_link` kretprobe 隐藏 `/proc/<pid>/fd/<fd>` 并对 `AF_UNIX` socket 脱敏 `SO_PEERCRED`）
3. **自动回收（进程退出 / 定期 GC）**：
   - 当目标进程完全退出时，内核通过 `neozygisk_lifecycle` 的退出钩子（配合 `mm_users == 0` / `pid_task` 检查与后台定期 GC）自动清理该进程的 VMA/FD 规则，即使主线程先于工作线程退出也不会提前失效，同时避免内存与规则泄漏。

---

## 2. 零破坏兼容性探测

模块**无需**升级 `ZYGISK_API_VERSION`（继续保持 `ZYGISK_API_VERSION = 4` 或 `5` 即可，确保在 Magisk、ZygiskNext、ReZygisk 上正常加载）。

将 [`neozygisk_hide.hpp`](../loader/src/include/neozygisk_hide.hpp) 引入你的模块工程后，调用：

```cpp
const NeoZygiskHideApi *hide_api = neozygisk::ProbeHideApi(api);
```

其内部调用：
```cpp
api->pltHookRegister(0, 0, "__neozygisk_hide_api__", nullptr, &out);
```
- **在 NeoZygisk 上**：返回有效的 `const NeoZygiskHideApi *`（`abi_version >= 1`）。
- **在其他 Zygisk 实现上**：`dev == 0 && inode == 0` 直接触发早退，`out` 保持 `nullptr`，**零副作用、不崩溃**，模块可平滑回退到用户态隐藏方案（如 `memfd` + `mremap` 或 `prctl(PR_SET_VMA_ANON_NAME)`）。

---

## 3. 接口能力说明

### 3.1 `NeoZygiskHideApi`（`preAppSpecialize` / `postAppSpecialize` 内使用）

```cpp
struct NeoZygiskHideApi {
    uint32_t abi_version;
    int (*connect_hide)();
    bool (*hide_vma_anon)(int hide_fd, uint64_t start, uint64_t end, const char *label);
    bool (*hide_vma_remove)(int hide_fd, uint64_t start, uint64_t end);
    bool (*unhide_vma)(int hide_fd, uint64_t start, uint64_t end);
    bool (*clear_vma)(int hide_fd);
    bool (*hide_path)(int hide_fd, const char *abs_path);
    uint8_t (*query_caps)(int hide_fd);
    bool (*hide_fd)(int hide_fd, int target_fd);
    bool (*sanitize_peercred)(int hide_fd, int target_fd);
    bool (*unhide_fd)(int hide_fd, int target_fd);
};
```

### 3.2 内联直连函数（推荐在后台线程使用）

`NeoZygiskHideApi` 中的函数指针位于加载器 `libzygisk.so` 内。如果模块在 `postAppSpecialize` 返回后（例如 `ZygiskQAuxiliary` 的 `InjectionThread`）才完成负载加载，此时 `libzygisk.so` 可能已被清理/卸载。**请使用 `neozygisk_hide.hpp` 中提供的 header-only 内联函数直接操作 `hide_fd`**：

- `neozygisk::QueryCaps(hide_fd)`：返回可用能力位掩码：
  - `NEOZYGISK_CAP_VMA_HIDE` (`1 << 0`)：`vma_hide` 内核特性可用
  - `NEOZYGISK_CAP_PATH_HIDE` (`1 << 1`)：`path_hide` 内核特性可用
  - `NEOZYGISK_CAP_FD_HIDE` (`1 << 2`)：`fd_hide` 内核特性可用
- `neozygisk::HideVmaAnon(hide_fd, start, end, label)`：
  - 将 `/proc/self/maps`（及 `/proc/self/smaps` 头行）中与 `[start, end)` 重叠的 VMA 的 `dev`/`inode`/路径覆写为 `00:00 0 [anon:<label>]`（若 `label` 为 `nullptr` 或空字符串，则伪装为无名匿名映射）。
  - **支持 file-backed VMA（如 `.so`、`/memfd:...`）和匿名 VMA（如 `[anon:dalvik-DEX data]`）**，无需用户态 `mremap` 搬运内存。
- `neozygisk::HideVmaRemove(hide_fd, start, end)`：
  - 将 `[start, end)` 对应的 VMA 项从 `/proc/self/maps` 和 `/proc/self/smaps` 中完整移除（`smaps` 连同 `Size`/`Rss`/`VmFlags` 指标块一并隐藏）。
- `neozygisk::UnhideVma(hide_fd, start, end)` / `neozygisk::ClearVma(hide_fd)`：
  - 取消指定区间或当前进程的全部 VMA 规则。
- `neozygisk::HidePath(hide_fd, abs_path)`：
  - 动态向内核 `path_hide` 注册额外需要隐藏的绝对路径（最大长度 255 字节，普通 App UID `stat`/`openat` 将收到 `-ENOENT`；全局生效，上限 16 条额外路径）。
- `neozygisk::HideFd(hide_fd, target_fd)` / `neozygisk::SanitizePeercred(hide_fd, target_fd)` / `neozygisk::UnhideFd(hide_fd, target_fd)`：
  - `HideFd`：同时隐藏 `/proc/<pid>/fd/<target_fd>`（及 `/proc/<pid>/task/<tid>/fd/<target_fd>`，`readlink`/`open`/`stat` 返回 `-ENOENT`），并在 `target_fd` 为 `AF_UNIX` socket 时将内核 `sk_peer_pid` / `sk_peer_cred` 脱敏为当前进程自身凭据，消除 `getsockopt(SO_PEERCRED)` 暴露对端 `uid=0` 的风险（要求 `abi_version >= 2`；如需将 `sk_peer_cred` 脱敏为应用 UID，请在 `postAppSpecialize` 完成 `setuid` 后调用）。
  - `SanitizePeercred`：仅对 `AF_UNIX` socket 脱敏 `SO_PEERCRED` / `SO_PEERPIDFD`，不隐藏 `/proc/<pid>/fd/<target_fd>`。

---

## 4. 接入示例（兼容回退模式）

```cpp
#include "zygisk_api.hpp"
#include "neozygisk_hide.hpp"

namespace {
int g_hide_fd = -1;
bool g_has_vma_hide = false;
}

class MyModule final : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        api_ = api;
        env_ = env;
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        if (!IsTargetApp(args)) {
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        // 1. 探测 NeoZygisk 内核隐藏接口（非 NeoZygisk 环境安全返回 nullptr）
        if (const auto *hide_api = neozygisk::ProbeHideApi(api_)) {
            g_hide_fd = hide_api->connect_hide();
            if (g_hide_fd >= 0) {
                api_->exemptFd(g_hide_fd);
                const uint8_t caps = hide_api->query_caps(g_hide_fd);
                g_has_vma_hide = (caps & NEOZYGISK_CAP_VMA_HIDE) != 0;

                // 可选：隐藏模块磁盘目录
                if (caps & NEOZYGISK_CAP_PATH_HIDE) {
                    hide_api->hide_path(g_hide_fd, "/data/adb/modules/my_module");
                }
            }
        }
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs *) override {
        // 2. 隐藏自身 .so 在 /proc/self/maps 中的路径（伪装为 JIT cache）
        if (g_has_vma_hide) {
            HideMySoRangesViaKernel();
        } else {
            // 回退到用户态 memfd + mremap（如 so_hider.cpp）
            FallbackUserspaceSoHide();
        }

        // 3. 若使用 InMemoryDexClassLoader / memfd，加载完成后也可直接用内联函数伪装：
        //    neozygisk::HideVmaAnon(g_hide_fd, start, end, "dalvik-jit-code-cache");
        //    (注意：不要再通过 preAppSpecialize 保存的 hide_api 指针调用)
    }

private:
    zygisk::Api *api_ = nullptr;
    JNIEnv *env_ = nullptr;
};
```

---

## 5. 最佳实践与注意事项

1. **优先使用 `HideVmaAnon` 而非 `HideVmaRemove`**：
   - 将 `.so` 或 `memfd` 的 VMA 伪装成 `[anon:dalvik-jit-code-cache]` 或纯匿名映射（`label = nullptr`），可保留地址空间可见性，避免部分风控通过函数指针/栈回溯或 `mincore` 交叉校验发现“可执行指针处于未映射空洞”而触发异常告警。
2. **仅负责 `maps` / `smaps` 与路径视图**：
   - 内核 `vma_hide` 不会修改用户态 linker 的 `link_map` / `soinfo` 链表，也不会清理 Java 层 `ClassLoader` 引用或内存特征字节。模块仍应在 `postAppSpecialize` 单线程窗口执行 `HideLinkMapName` 等用户态 linker 清理。
3. **后台线程注意生命周期**：
   - 在 `preAppSpecialize` 获取 `hide_fd` 并调用 `api->exemptFd(hide_fd)`；
   - 若在 `postAppSpecialize` 之后（如 `InjectionThread`）继续使用，请只保留 `int hide_fd` 并调用 `neozygisk::HideVmaAnon(hide_fd, ...)` 等头文件内联函数；全部隐藏完成后 `close(hide_fd)` 即可，已下发的 VMA 规则会在进程退出时由内核自动回收。
4. **内核配置开关**：
   - 宿主设备需在 `kernel-modules.conf` 中启用 `vma_hide=1`（默认已开启）及 `lifecycle=1`（用于进程退出自动清理规则）；如需使用 `HidePath`，需将 `path_hide` 设为 `1`（工作目录迁移至 `/data/system_de/` 后默认关闭）。
