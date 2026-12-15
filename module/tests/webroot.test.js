const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const WEBROOT = path.resolve(__dirname, "..", "src", "webroot");

function loadScript(name, language = "en") {
  const timers = new Map();
  let nextTimer = 1;
  const elements = new Map();
  const document = {
    addEventListener() {},
    documentElement: { lang: "en" },
    getElementById(id) {
      if (!elements.has(id)) {
        elements.set(id, {
          className: "",
          disabled: false,
          hidden: false,
          textContent: "",
          classList: { add() {}, toggle() {} },
          setAttribute() {},
        });
      }
      return elements.get(id);
    },
    querySelectorAll() {
      return [];
    },
  };
  const window = {};
  const context = {
    Promise,
    Uint8Array,
    TextDecoder,
    atob,
    clearTimeout(id) {
      timers.delete(id);
    },
    console,
    document,
    localStorage: {
      getItem() {
        return null;
      },
      setItem() {},
    },
    navigator: { language },
    setTimeout(callback, delay) {
      const id = nextTimer++;
      timers.set(id, { callback, delay });
      return id;
    },
    window,
  };
  vm.createContext(context);
  const source = fs
    .readFileSync(path.join(WEBROOT, name), "utf8")
    .replaceAll("@WORK_DIRECTORY@", "/data/system_de/neozygisk")
    .replaceAll("@MODULE_ID@", "zygisksu");
  vm.runInContext(source, context);
  return { context, timers, window };
}

test("authoritative status is independent of module display text", () => {
  const { context } = loadScript("script.js");
  const propText = [
    "id=zygisksu",
    "name=NeoZygisk",
    "version=v2.4",
    "author=JingMatrix",
    "description=Zygote injection with ptrace.",
    "\tmonitor: stopped",
    "\tzygote64: not injected",
    "\tdaemon64: running",
    "\t\tRoot: KernelSU",
    "\t\tModules (1):",
    "\t\t\tzygote_next: cleaned",
    "\t\t\tmonitor: tracing",
    "\t\t\tversion=9.9",
    "\tzygote_next: cleanup failed",
  ].join("\n");
  const statusText = [
    "\tmonitor: stopped",
    "\tzygote64: not injected",
    "\tdaemon64: running",
    "\tzygote_next: cleanup failed",
  ].join("\n");

  const sections = context.parseSectionOutput(
    `---PROP---\n${Buffer.from(propText).toString("base64")}\n` +
      `---STATUS---\n${Buffer.from(statusText).toString("base64")}\n` +
      "---ROOT---\n---ROM---\n---DEVICE---\n---MODULES---\n",
  );
  const snapshot = context.buildSnapshot(sections);

  assert.equal(snapshot.status.monitor, "stopped");
  assert.equal(snapshot.status.zygote64, "not injected");
  assert.equal(snapshot.status.daemon64, "running");
  assert.equal(snapshot.status.zygote_next, "cleanup failed");
  assert.equal(snapshot.prop.version, "v2.4");
  assert.equal(context.overallTone(snapshot.status), "down");
});

test("a zygote that needs restart is a warning, not unknown", () => {
  const { context } = loadScript("script.js");
  const status = context.parseStatusProp(
    "\tmonitor: \t😋 tracing\n" +
      "\tzygote64:\t⚠️ needs restart\n" +
      "\tdaemon64:\t😋 running\n",
  );
  assert.equal(status.zygote64, "needs restart");
  assert.equal(context.overallTone(status), "warn");
});

test("legacy hot-install status is ignored", () => {
  const { context } = loadScript("script.js");
  const status = context.parseStatusProp(
    "\tmonitor: \t😋 tracing (init detached)\n" +
      "\tzygote64:\t😋 injected\n" +
      "\tdaemon64:\t😋 running\n" +
      "\tpending_reboot:\t⚠️ reboot required\n",
  );
  assert.equal(status.pending_reboot, undefined);
  assert.equal(context.overallTone(status), "ok");
});

test("a reattach retry is a warning", () => {
  const { context } = loadScript("script.js");
  const status = context.parseStatusProp(
    "\tmonitor: \t⚠️ tracing (init detached; reattach pending)\n" +
      "\tzygote64:\t😋 injected\n" +
      "\tdaemon64:\t😋 running\n",
  );
  assert.equal(context.normalizeStatus(status.monitor), "unclean");
  assert.equal(context.overallTone(status), "warn");
});

test("a failed zygote restart is surfaced as a warning", () => {
  const { context } = loadScript("script.js");
  const status = context.parseStatusProp(
    "\tmonitor: \t😋 tracing (init detached)\n" +
      "\tzygote64:\t😋 injected\n" +
      "\tdaemon64:\t😋 running\n" +
      "\trestart:\tzygote start failed\n",
  );
  assert.equal(status.restart, "zygote start failed");
  assert.equal(context.overallTone(status), "warn");
});

test("a completed zygote restart does not turn the status red", () => {
  const { context } = loadScript("script.js");
  const status = context.parseStatusProp(
    "\tmonitor: \t😋 tracing (init detached)\n" +
      "\tzygote64:\t😋 injected\n" +
      "\tdaemon64:\t😋 running\n" +
      "\trestart:\tsucceeded: zygote restarted\n",
  );
  assert.equal(context.overallTone(status), "ok");
});

test("zygote_next cleanup uses its own past-tense status label", () => {
  const { context } = loadScript("script.js");
  assert.equal(context.displayStatusKey("v-zygote-next", "cleaned", "clean"), "cleaned");
  assert.equal(context.t("cleaned"), "Cleaned");
});

test("kernel detail labels follow the selected language", () => {
  const { context } = loadScript("script.js", "zh-CN");
  assert.equal(context.t("zygote_next"), "Zygote Next");
  assert.equal(context.t("cleaned"), "已清理");
  assert.equal(context.kernelMetric("kernel_fork", 3), "派生=3");
  assert.equal(context.kernelState("loaded"), "已加载");
});

test("kernel detail rendering is localized", () => {
  const { context } = loadScript("script.js", "zh-CN");
  context.renderKernelModules({
    lifecycle: {
      state: "loaded",
      enabled: "1",
      fork_events: "297",
      exec_events: "7",
      exit_events: "1",
      tracked: "6",
      dropped: "0",
    },
    path_hide: null,
    mnt_guard: {
      state: "loaded",
      enabled: "1",
      takeover: "1",
      patch_mode: "b",
      patched: "1",
      normalize: "1",
      calls: "141",
      namespaces: "141",
      mounts_privatized: "0",
      mounts_removed: "36",
      normalize_failures: "0",
      unmount_failures: "0",
      residual_mounts: "0",
      lock_namespace_sem_self_held: "0",
      lock_namespace_sem_other_held: "12",
      lock_mount_hash_held: "0",
    },
    loaded: new Set(["neozygisk_kernel"]),
  });
  const detail = context.document.getElementById("v-k-detail").textContent;
  assert.match(detail, /派生=297 执行=7 退出=1 跟踪=6 丢弃=0/);
  assert.match(detail, /挂载隔离: 状态=已加载 接管=1 模式=b/);
  assert.doesNotMatch(detail, /fork=|state=loaded/);
});

test("zygote_next displays Cleaned in English", () => {
  const { context } = loadScript("script.js", "en");
  context.renderStatus("v-zygote-next", "cleaned");
  assert.equal(context.document.getElementById("v-zygote-next").textContent, "Cleaned");
});

test("status command uses the configured work directory and module id", () => {
  const { context } = loadScript("script.js");
  const command = context.unifiedStatusCommand();
  assert.match(command, /\/data\/adb\/modules\/zygisksu\/bin\/zygisk-ptrace64/);
  assert.match(command, /\/data\/system_de\/neozygisk\/status/);
});

test("kernel module status is parsed", () => {
  const { context } = loadScript("script.js");
  const parsed = context.parseKernelModuleStatus(
    [
      "lifecycle:",
      "state=loaded",
      "enabled=1",
      "fork_events=907",
      "exec_events=1",
      "exit_events=13",
      "dropped=0",
      "tracked=2",
      "path_hide:",
      "state=resolved",
      "enabled=1",
      "hidden=2",
      "allowed=8",
      "errors=0",
      "mnt_guard:",
      "state=loaded",
      "enabled=1",
      "patched=1",
      "normalize=1",
      "calls=42",
      "namespaces=40",
      "mounts_privatized=120",
      "normalize_failures=0",
      "residual_mounts=0",
      "vma_hide:",
      "enabled=1",
      "hidden=7",
      "fd_hide:",
      "enabled=1",
      "hidden=3",
      "loaded:",
      "neozygisk_kernel",
      "neozygisk_lifecycle",
      "neozygisk_path_hide",
    ].join("\n"),
  );

  assert.equal(parsed.lifecycle.state, "loaded");
  assert.equal(parsed.lifecycle.fork_events, "907");
  assert.equal(parsed.path_hide.state, "resolved");
  assert.equal(parsed.path_hide.hidden, "2");
  assert.equal(parsed.mnt_guard.state, "loaded");
  assert.equal(parsed.mnt_guard.enabled, "1");
  assert.equal(parsed.mnt_guard.patched, "1");
  assert.equal(parsed.mnt_guard.mounts_privatized, "120");
  assert.equal(parsed.vma_hide.enabled, "1");
  assert.equal(parsed.vma_hide.hidden, "7");
  assert.equal(parsed.fd_hide.enabled, "1");
  assert.equal(parsed.fd_hide.hidden, "3");
  assert.equal(parsed.loaded.has("neozygisk_kernel"), true);
  assert.equal(parsed.loaded.has("neozygisk_lifecycle"), true);
  assert.equal(parsed.loaded.has("neozygisk_path_hide"), true);
});

test("kernel status command queries the tracer stealth channel", () => {
  const { context } = loadScript("script.js");
  const command = context.unifiedStatusCommand();
  assert.match(command, /"\$tracer" kernel-status/);
});

test("the UI exposes a mount guard status row", () => {
  const html = fs.readFileSync(path.join(WEBROOT, "index.html"), "utf8");
  assert.match(html, /id="v-k-mnt-guard"/);
  assert.match(html, /data-i18n="kernel_mnt_guard"/);
});

test("callback bridge is invoked exactly once", async () => {
  const { context, timers, window } = loadScript("kernelsu.js");
  let calls = 0;
  let callbackName = "";
  const bridge = {
    exec(command, options, callback) {
      calls += 1;
      callbackName = callback;
      return undefined;
    },
  };

  const resultPromise = context.callExec(bridge, "true", {});
  assert.equal(calls, 1);
  assert.equal(typeof window[callbackName], "function");

  window[callbackName](0, "ok", "");
  const result = await resultPromise;

  assert.equal(calls, 1);
  assert.equal(result.code, 0);
  assert.equal(result.stdout, "ok");
  assert.equal(timers.size, 0);
});

test("bridge timeout rejects without running the command again", async () => {
  const { context, timers } = loadScript("kernelsu.js");
  let calls = 0;
  const bridge = {
    exec() {
      calls += 1;
      return undefined;
    },
  };

  const resultPromise = context.callExec(bridge, "true", {});
  const rejection = assert.rejects(resultPromise, /Bridge exec timed out/);
  assert.equal(calls, 1);
  assert.equal(timers.size, 1);

  const [{ callback }] = timers.values();
  callback();
  await rejection;
  assert.equal(calls, 1);
});

test("promise bridge result remains supported", async () => {
  const { context } = loadScript("kernelsu.js");
  let calls = 0;
  const bridge = {
    exec() {
      calls += 1;
      return Promise.resolve({ errno: 0, stdout: "promise result", stderr: "" });
    },
  };

  const result = await context.callExec(bridge, "true", {});
  assert.equal(calls, 1);
  assert.equal(result.stdout, "promise result");
});
