# 稳态 detach init

## 背景

DuckDetector 在 2026-11-29 的 `System ptrace (I/O)` 检测里，用 `crash_dump` 的
`/proc/self/io` 读数反推 init 或 zygote 的线程是否被 trace。NeoZygisk 为了等待 init fork
zygote，长期对 pid 1 持有 `PTRACE_SEIZE(..., PTRACE_O_TRACEFORK)`，因此 init 会一直带着
非零 `TracerPid`。在该设备上，init 的 3 个线程里只有主线程被 trace，检测器读到的
`19 = 3 + 7 × (3 − 1) + 2 × 1` 正好唯一对应“1 个 traced 线程”，所以判红。

## 目标

- 首次开机注入完成后，init 不再被 `ptrace` 附着，扫描时 `TracerPid` 为 0。
- zygote / `zygote_next` 重启后仍能自动重新附着 init 并完成注入，不需要人工 `rearm`。
- 安装和更新统一要求完整冷重启；disarm、`zygote_next` 一次性挂载清理的行为保持不变。

## 状态机

`tracing_state_` 仍表示“monitor 是否 armed”，新增 `init_attached_` 表示 pid 1 当前是否
真的被附着。稳态下状态文件显示 `tracing (init detached)`，WebUI 仍按 `tracing` 归类。

1. 开机阶段保持附着，按原路径拦截 zygote、stub zygote 和 `zygote_next`。
2. 每次注入成功或 `zygote_next` 清理完成后，把 detach 截止时间推到 3 秒后。3 秒用来让
   同一轮启动里的 `zygote_next`、第二个 ABI 的 zygote 和 stub 链完成 fork。
3. 250ms/1s 的 `timerfd` 检查截止时间和条件：本 ABI 的 zygote 已 `Injected`，且没有待
   exec 的候选进程。满足后 `PTRACE_INTERRUPT(1)`，在 `PTRACE_EVENT_STOP` 上
   `PTRACE_DETACH(1)`。detach 还要求没有待执行的 rearm、没有重新附着重试、没有待补登的
   steady watch、没有运行中的异步 injector，并且当前 daemon 仍为 running。收到 ptrace
   stop 后重新计算这些条件，条件失效时恢复 init 运行。只有 detach 成功才发布
   `init detached` 状态；失败时在 1 秒后重试。
4. 稳态只监视已完成注入的 zygote、`zygote_next` 和 stub；每 250ms 用 pid + starttime
   检查一次。任一进程消失时立即重新 `PTRACE_SEIZE(1)`，1 秒后调用现有
   `ZygoteAbiManager::rearm()`。所有 rearm 都在 monitor 事件循环之外异步执行；模块快照
   刷新放在 tracer 子进程，socket 读写有 2 秒超时，injector 总时限为 20 秒。
5. 恢复期间每秒补一次扫描，健康稳态每 10 秒扫描：发现没有本库映射的 zygote 就 rearm；
   已有一个健康 watch 时，短暂出现的同身份额外进程不会抢先触发恢复。发现未被清理标记覆盖的
   `zygote_next` 就先重新附着 init，再重启它，让新实例的 exec 事件回到 monitor 手里。
   进入 zygote_next fallback 后扫描不再重启该进程，避免清理功能已关闭时形成
   kill/restart 循环。

## 冷启动与 stub 验证矩阵

身份识别必须同时满足 executable、`comm == "main"`、zygote cmdline，以及父进程是 init
或 `stub_zygote`。因此 normal 和 stub 链使用同一套规则，不再依赖 `ppid == 1`。

| 场景 | 必须确认 |
| --- | --- |
| normal 冷启动 | init `TracerPid=0`；zygote 父进程为 init；zygote `TracerPid=0`；`libzygisk` 已映射；daemon running |
| stub 冷启动 | 同上，但真实 zygote 的父进程 executable 含 `stub_zygote` |
| zygote 重启 | monitor 重新 seize init，完成注入后回到 init detached，不留下常驻 trace |
| `zygote_next` 重启 | 一次性清理完成并回到 clean；init 最终 detached |
| detach 失败注入 | 状态保持 tracing；恢复 init 后重试，只有成功 detach 才显示 detached |
| `/proc` 瞬时错误注入 | 监视项保留；只有 PID 消失或 starttime 改变才 rearm |

Windows 上可对已连接设备执行只读检查：

```powershell
.\loader\tests\device\check_zygote_matrix.ps1 -Device <serial>
.\loader\tests\device\check_zygote_matrix.ps1 -Device <serial> -RequireStub
```

host 侧 `zygote_identity_test` 覆盖 normal parent、stub parent、普通 app cmdline、
system_server、webview_zygote 和错误 executable 的接受/拒绝规则。
host 侧 `steady_state_test` 覆盖 detach 的所有阻断条件，包括待执行 rearm、重新附着重试、
watch 补登、daemon 失联和 zygote_next fallback。

## 关键约束

- 只有 `comm == "main"` 的 heartbeat 才算 zygote。`system_server`、`webview_zygote`、
  `app_zygote` 和普通 app 都会改 comm；把它们当成 zygote 会让每次 app 退出都触发 rearm。
- `stop_monitor()` 同时等待控制 socket 关闭和 `TracerPid(1) == 0`。稳态下 init 本来就是
  未附着，只看 `TracerPid` 会在旧 monitor 还活着时误判为已经退出。
- 读取 `/proc/<pid>/stat` 出现暂时错误时不删除监视项；只有 PID 明确不存在或 starttime
  已变化才视为旧进程退出，防止瞬时 I/O 错误触发不必要的 rearm。
- init fork 出的子进程可能在被 `PTRACE_EVENT_STOP` 停住之前就退出。等待 exec 的候选
  集合必须丢弃这种已退出 PID，并在 lifecycle tick 中清理已经消失的候选；否则
  `has_pending_candidates()` 会永久为真，稳态 detach 永远不会发生。
- `rearm` 最多重试 20 次（每次 1 秒）。暂时失败时保持 init 附着；返回 `NeedsRestart`
  时才把 monitor 置为停止，并保留 `zygote needs restart` 状态，不再无限重试。
- 安装器不再替换 live monitor，也不提供 `MODULE_HOT_INSTALL_REQUEST` 路径。monitor、
  daemon、injector 和模块脚本必须从下一次冷启动开始共同生效。

## 已知边界

- zygote 被杀后、monitor 重新 seize init 之前，init 可能已经把新 zygote fork 出去。此时
  fork 事件会丢，但 1 秒后的 `rearm()` 会 attach 运行中的 zygote 和 `system_server`，
  这是仓库原有的 late-load 恢复路径。该窗口内新 app 可能短暂拿不到模块。
- `zygote_next` 如果死在重新附着之前，10 秒扫描会通过“重启它让 init 重新 fork”来恢复；
  在这段时间里，native isolated service 可能读到未清理的挂载视图。正常 singleton 生命周期
  下不会出现，只有异常重启才会。
- 完整的冷启动矩阵（zygote crash loop、OTA 后首次启动、stub zygote 设备）仍需在
  对应环境补测。

## 验证记录

- `:module:zipDebug` / `:module:zipRelease` 构建通过。
- 早期开发构建在 OnePlus PJZ110（Android 17，KernelSU）完成 zygote 重启后：
  `init Threads=3, TracerPid=0`，状态 `tracing (init detached)`，
  `zygote64=injected`、`daemon64=running`、`zygote_next=cleaned`。
- 稳态下 `kill -9` zygote64 后，monitor 存活并自动重新附着 init；init 重启的新 zygote
  再次注入成功，状态回到 `tracing (init detached)`，`init TracerPid=0`。
- DuckDetector 2026.11.29-5d35308d 扫描不再命中 `System ptrace (I/O)`。
- 2026-11-30 debug 冷启动复现到 init 子进程 `4716` 在 attach 停止前被 `SIGKILL`：
  旧逻辑会把它永久留在候选集合，修复后该事件被忽略，`pending candidates=0`，
  init 在注入完成后正常 detach，`TracerPid=0`。
