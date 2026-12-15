# NeoZygisk

NeoZygisk is a Zygisk implementation built on
[`ptrace`](https://man7.org/linux/man-pages/man2/ptrace.2.html). It provides the Zygisk module API for APatch and
KernelSU and can replace Magisk's built-in Zygisk on supported devices.

> [!IMPORTANT]
> Starting with commit [4801182](https://github.com/Yuko1997/NeoZygisk/commit/4801182aa0b66344666b11422e4a3eec1727bc40),
> this branch introduces kernel-space code: a loadable module that hooks `copy_mnt_ns` to normalize and filter mount
> namespaces, optionally hides `/data/system_de/neozygisk` from application `stat` calls, and consumes zygote fork/exec events through
> tracepoints and kprobes. It is built and tuned exclusively for the maintainer's device, relying on that kernel's
> private structures, symbol CRCs and ABI. This branch is therefore no longer suitable as a general-purpose solution.

## Highlights

- Zygisk API compatibility with Magisk's implementation.
- A minimal injection path with short-lived tracing and trace cleanup after module loading.
- Steady-state operation leaves init untraced once the boot-time zygotes are injected.
- DenyList-aware mount isolation for applications that must not see root or module mounts.
- Dedicated Android 17 `zygote_next` handling for native isolated services.
- SELinux rules scoped to the operations required by each cleanup path.
- A KernelSU/APatch WebUI for injector, daemon, module, and device status.
- Executable installs and updates require a full cold reboot so the monitor, daemon and injector change together.
- WebUI-only asset changes can be hot-installed without a reboot.

## How It Works

NeoZygisk traces the platform zygote startup path, injects modules into application processes, and removes its
injection traces once the modules have finished loading. The same monitor also supports stub zygote chains used by some
devices and emulators. After the boot-time zygotes are injected, the monitor detaches from init and watches those
processes instead. A watched zygote or `zygote_next` exit re-arms the monitor, so a restart is still caught without
leaving a permanent `TracerPid` on init.

For DenyList entries, NeoZygisk prevents the application from inheriting root and module mounts. The existing app
zygote path is unchanged. A process marked for unmounting receives a clean mount namespace before it begins running
application code.

The monitor forks one `zygiskd` daemon per active ABI. The daemon owns the module snapshot and the module companion
processes, and it is bound to the monitor's lifetime. Installs and updates therefore become active on the next cold
boot, when both processes start from the same module version.

### Android 17 Native Zygote

Android 17 introduced `/system/bin/zygote_next`, which launches native isolated services without entering the Java
zygote. NeoZygisk handles this path with a one-shot session:

1. Stop `zygote_next` at its exec event before it can fork a native isolated service.
2. Move the target into a new mount namespace and verify its namespace inode changed.
3. Use a short-lived helper to make the mount tree private and remove records matching DuckDetector's root-marker
   predicate.
4. Verify the resulting mount view independently, including anchor mounts and non-marker records.
5. Detach and confirm `TracerPid` returns to zero.

If cleanup cannot complete safely, NeoZygisk restores the original namespace or terminates and retries the target.
An unavailable probe must not be treated as a clean result.

## DenyList

Use the root manager's own application setting:

- **APatch/KernelSU:** enable **Umount modules** for the target application.
- **Magisk:** add the application to **Configure DenyList**.

Do not enable Magisk's **Enforce DenyList** option for this module. That option enables Magisk's separate DenyList
implementation, may conflict with NeoZygisk, and does not guarantee the same mount visibility.

## Requirements

- Android 8.0 or newer.
- APatch, KernelSU, or Magisk at a version accepted by the module installer.
- A supported ABI: `arm64-v8a`, `armeabi-v7a`, `x86_64`, or `x86`.

Install the packaged ZIP from the root manager. Recovery-only installation is not supported.

## Updating

Install the new ZIP from the root manager, then perform a full reboot. NeoZygisk intentionally does not replace a
live monitor or switch module binaries in place. Until the reboot, the running version keeps doing whatever it was
doing when the ZIP was installed.

WebUI-only changes do not touch the monitor, daemon, injector, or kernel module. Apply them to the installed module
without rebooting:

```powershell
.\gradlew.bat :module:hotInstallWebUIRelease
```

## WebUI

KernelSU and APatch can open the module WebUI directly from the module page. It shows the
current injector and Android 17 native zygote status, active Zygisk modules, and device details.
Status is read through the tracer from the monitor-owned `/data/system_de/neozygisk/status` file, so
the WebUI does not depend on the shell being able to read that directory directly. Module metadata
and daemon display text remain in the human-readable `module.prop` view.

The WebUI reports the processes from the current boot. After installing a ZIP, expect the old version to remain
active until the device is fully rebooted.

## Troubleshooting

If a module update succeeds but Zygisk modules are not loading, check the status first:

```text
monitor:     tracing (init detached)
zygote64:    injected
daemon64:    running
zygote_next: cleaned
```

The `daemon64` line is the important one. `tracing (init detached)` is the normal steady state:
the monitor keeps watching the injected processes without holding a `ptrace` attachment on init.
A state with only `monitor: tracing` means init is still attached while the running zygote has not
been replaced yet, so no `zygiskd` daemon is serving new processes. Follow the status and boot logs before
deciding whether the current module set is healthy.

`tracing (init detached; reattach pending)` means init is not currently attached and the monitor is
retrying the re-seize. The monitor will not detach again until that recovery settles. A
`restart:` line records the last zygote restart request for the current boot; `pending` or
`failed` values need attention.

Also check:

```bash
ps -A | grep -E 'zygisk-ptrace64|zygiskd'
logcat -d | grep -E 'Failed to receive client FD|system service is not ready'
```

After installing or updating NeoZygisk, perform a full reboot before checking the status.

## Build

The project uses the Gradle wrapper and the Android SDK/NDK versions declared in the root build files.

```powershell
.\gradlew.bat :module:zipRelease
.\gradlew.bat :module:zipDebug
```

After the module is installed, WebUI-only changes can be refreshed without a reboot:

```powershell
.\gradlew.bat :module:hotInstallWebUIRelease
```

The module ZIPs are written to `module/build/outputs/release/`. Release builds disable ptrace file logging and
zygote_next fault injection. Debug builds enable both.

## Tests

Host tests cover mountinfo parsing, the DuckDetector marker predicate, mount subtree planning, propagation checks,
snapshot preservation, zygote identity, and the steady-state detach/fallback gates. On Windows they can be built with
the Android NDK and optionally run on a connected device:

```powershell
.\loader\tests\host\build_and_run.ps1
.\loader\tests\host\build_and_run.ps1 -Device emulator-5554
node --test module/tests/webroot.test.js
```

After a full cold boot, the read-only device matrix checker validates init, zygote,
daemon and library state. On a stub-zygote device, add `-RequireStub`:

```powershell
.\loader\tests\device\check_zygote_matrix.ps1 -Device <serial> -RequireStub
```

On Linux, the same tests can be built directly with CMake:

```bash
cmake -S loader/tests/host -B build/host-tests
cmake --build build/host-tests
ctest --test-dir build/host-tests --output-on-failure
```

The Android 17 mount cleanup design and verification requirements are documented in
[docs/zygote-next-cleanup.md](docs/zygote-next-cleanup.md). Emulator startup instructions are in
[docs/Vmdevice.md](docs/Vmdevice.md).

## Project Layout

- `loader/`: C++ injector, ptrace monitor, mount planning, and Android 17 native zygote cleanup.
- `zygiskd/`: Rust daemon for module loading, process flags, and namespace management.
- `module/`: Flashable module scripts, update metadata, and release packaging.
- `loader/tests/host/`: Host-side differential and unit tests.

## License

NeoZygisk is licensed under the terms in [LICENSE](LICENSE).
