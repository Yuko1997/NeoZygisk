# NeoZygisk 性能基准

`Invoke-Benchmark.ps1` 在真实设备上按固定配置矩阵采集性能数据，`New-BenchmarkReport.ps1` 把原始数据生成 `docs/performance-baseline.md` 风格的报告。默认快速模式把单个变体的测量窗口限制在 180 s 内。

## 配置矩阵

| 变体 | 关键配置 |
| --- | --- |
| `userland` | 全部内核 feature 关闭，monitor 使用轮询回退 |
| `lkm-default` | `lifecycle=1`、`mnt_guard=1`、`vma_hide=1`、`fd_hide=1`、`hide_module=1` |
| `lkm-no-mnt` | 在默认值上关闭 `mnt_guard` |
| `lkm-no-kprobe` | 在默认值上关闭 `vma_hide` 和 `fd_hide` |
| `lkm-no-hidden` | 可选：在默认值上关闭 `hide_module` |

默认矩阵只跑 `userland`、`lkm-default`、`lkm-no-mnt`、`lkm-no-kprobe`。每个变体先读取当前 boot 的运行状态和配置；已经满足目标时不重启，只在需要切换内核模块参数时冷启动。脚本结束时恢复运行前的配置；如果当前 live 状态已经匹配 `lkm-default`，不再额外重启。

## 采集项

- 从 `adb reboot` 到 `zygisk-ptrace status` 报告 `monitor: tracing`、`zygote: injected`、`daemon: running` 的耗时。
- 8 个代表应用的 `am start -W` 冷启动耗时，每个应用 1 次，记录 `TotalTime`、`WaitTime`、`LaunchState` 和启动前 CPU。
- 10 s idle 的 monitor 和 daemon CPU 时间、PSS、RSS、FD 数。
- 100 次读取 `/proc/self/maps`、`/proc/self/status`、`/proc/self/mountinfo` 的耗时。
- `mnt_guard`、`lifecycle`、`path_hide` 等内核状态计数在应用批次前后的增量。
- `-GuardStats` 会在启用 `mnt_guard` 的 LKM 变体（如 `lkm-default`、`lkm-no-kprobe`、`lkm-no-hidden`）的测量窗口内打开 `guard_stats`，额外采集 `guard_ns`、`guard_ns_total_us`、`guard_ns_max_us` 与 `scanned_mounts`、`candidate_mounts`（`skipped_no_candidates` 与 `guarded_namespaces` 始终无条件采集）。

原始数据写入 `build/perf/<timestamp>/`，不会改动 `.gitignore`。

## 使用

```powershell
.\scripts\performance\Invoke-Benchmark.ps1 -Device <serial>
```

同时采集 `mnt_guard` 的单次耗时和快速路径命中：

```powershell
.\scripts\performance\Invoke-Benchmark.ps1 -Device <serial> -GuardStats
```

只采集当前已经安装的构建：

```powershell
.\scripts\performance\Invoke-Benchmark.ps1 -Device <serial> -SkipInstall -SkipBuild
```

从已有原始数据重新生成报告：

```powershell
.\scripts\performance\New-BenchmarkReport.ps1 `
  -RunDirectory build\perf\20261214-210000 `
  -OutputPath docs\performance-baseline.md
```

## 测量约定

- 每组配置先等待 `sys.boot_completed=1` 和 NeoZygisk 状态文件报告注入完成，再等待 `-SettleSeconds` 秒（默认 90 s）。
- 随后整批 `am force-stop` 8 个基准应用，连续采样 `-SteadyWindows` x `-SteadyWindowSeconds` 秒；最大 CPU 不超过 `-SteadyCpuPercent`（默认 8%）才进入测量。
- 每次应用启动前再次整批 `am force-stop` 8 个基准应用，并采样启动前 CPU；超过 `-LaunchCpuPercent`（默认 10%）的记录标记为污染，但主统计保留全部应用以保持覆盖。
- 单个变体从稳态门禁开始到采集结束必须小于 `-MaxVariantSeconds`（默认 180 s），超时直接失败。
- 设备重启后如果停在安全锁屏，脚本会打印提示并等待手动解锁；解锁等待不计入 180 s 测量预算。
- 应用启动主指标是 `TotalTime`；该字段无效时退回 `WaitTime`，报告中单独标记。
- 设备必须保持唤醒、解锁和 USB 供电；脚本会记录电量、温度和屏幕状态。
