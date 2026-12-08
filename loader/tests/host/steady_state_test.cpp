#include "steady_state.hpp"

#include <cstdio>

namespace {

int failures = 0;

void expect(bool condition, const char *name) {
    if (condition) return;
    std::fprintf(stderr, "FAIL: %s\n", name);
    ++failures;
}

zygisk::steady::DetachInputs ready_inputs() {
    zygisk::steady::DetachInputs inputs;
    inputs.init_attached = true;
    inputs.supported = true;
    inputs.zygote_injected = true;
    inputs.daemon_running = true;
    inputs.now_ms = 5000;
    inputs.not_before_ms = 5000;
    return inputs;
}

}  // namespace

int main() {
    auto inputs = ready_inputs();
    expect(zygisk::steady::can_detach(inputs), "ready steady state can detach");

    inputs.detach_pending = true;
    expect(!zygisk::steady::can_detach(inputs), "pending detach blocks a second detach");
    inputs = ready_inputs();
    inputs.attach_retry = true;
    expect(!zygisk::steady::can_detach(inputs), "reattach retry blocks detach");
    inputs = ready_inputs();
    inputs.rearm_scheduled = true;
    expect(!zygisk::steady::can_detach(inputs), "scheduled rearm blocks detach");
    inputs = ready_inputs();
    inputs.track_retry_pending = true;
    expect(!zygisk::steady::can_detach(inputs), "watch registration retry blocks detach");
    inputs = ready_inputs();
    inputs.daemon_running = false;
    expect(!zygisk::steady::can_detach(inputs), "dead daemon blocks detach");
    inputs = ready_inputs();
    inputs.pending_candidates = true;
    expect(!zygisk::steady::can_detach(inputs), "pending exec candidates block detach");
    inputs = ready_inputs();
    inputs.async_injector_pending = true;
    expect(!zygisk::steady::can_detach(inputs), "active async injector blocks detach");
    inputs = ready_inputs();
    inputs.now_ms = 4999;
    expect(!zygisk::steady::can_detach(inputs), "detach deadline is inclusive");
    inputs = ready_inputs();
    inputs.init_attached = false;
    expect(!zygisk::steady::can_detach(inputs), "detach requires an attached init");

    zygisk::steady::AdoptForkInputs fork_inputs;
    fork_inputs.live_watched_zygote = true;
    fork_inputs.watched_zygote_seen = true;
    fork_inputs.zygote_injected = true;
    expect(!zygisk::steady::should_adopt_init_fork(fork_inputs),
           "a live injected zygote leaves ordinary init forks alone");

    fork_inputs.zygote_injected = false;
    expect(!zygisk::steady::should_adopt_init_fork(fork_inputs),
           "a live zygote still blocks pre-exec adoption");

    fork_inputs.live_watched_zygote = false;
    fork_inputs.zygote_injected = true;
    expect(zygisk::steady::should_adopt_init_fork(fork_inputs),
           "a vanished watched zygote is adopted before the next tick");

    fork_inputs.watched_zygote_seen = false;
    fork_inputs.zygote_injected = true;
    expect(!zygisk::steady::should_adopt_init_fork(fork_inputs),
           "a stale injected state without a watch entry is not a fork target");

    fork_inputs.zygote_injected = false;
    fork_inputs.rearm_scheduled = true;
    expect(zygisk::steady::should_adopt_init_fork(fork_inputs),
           "a scheduled rearm may adopt the replacement zygote");

    fork_inputs.rearm_scheduled = false;
    fork_inputs.zygote_needs_restart = true;
    expect(zygisk::steady::should_adopt_init_fork(fork_inputs),
           "a zygote needing restart may adopt the replacement zygote");

    fork_inputs.init_attached = true;
    expect(!zygisk::steady::should_adopt_init_fork(fork_inputs),
           "attached init handles forks through PTRACE_O_TRACEFORK");

    expect(zygisk::steady::should_restart_native(false, true, false),
           "native restart is allowed for an unhandled live process");
    expect(!zygisk::steady::should_restart_native(true, true, false),
           "handled native cleanup blocks restart");
    expect(!zygisk::steady::should_restart_native(false, false, false),
           "absent native process blocks restart");
    expect(!zygisk::steady::should_restart_native(false, true, true),
           "fallback mode blocks native restart");

    return failures == 0 ? 0 : 1;
}
