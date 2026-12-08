#pragma once

namespace zygisk::steady {

struct DetachInputs {
    bool init_attached = false;
    bool detach_pending = false;
    bool attach_retry = false;
    bool rearm_scheduled = false;
    bool track_retry_pending = false;
    bool supported = false;
    bool zygote_injected = false;
    bool daemon_running = false;
    bool pending_candidates = false;
    bool async_injector_pending = false;
    long long now_ms = 0;
    long long not_before_ms = 0;
};

struct AdoptForkInputs {
    bool init_attached = false;
    bool live_watched_zygote = false;
    bool watched_zygote_seen = false;
    bool zygote_injected = false;
    bool zygote_needs_restart = false;
    bool rearm_scheduled = false;
};

/// True only when init is attached, every recovery action has settled, and the
/// current daemon still vouches for the injected zygote.
bool can_detach(const DetachInputs &inputs);

/// A steady-state monitor may adopt an init child before exec only when a watched
/// zygote is gone or a rearm is already in flight. Ordinary init services must be
/// left to init; seizing them races service startup and can eat their SIGCHLD.
bool should_adopt_init_fork(const AdoptForkInputs &inputs);

/// A native zygote may be restarted for interception unless cleanup already ran
/// for this process or the monitor deliberately entered fallback mode.
bool should_restart_native(bool cleanup_handled, bool native_present, bool fallback_active);

}  // namespace zygisk::steady
