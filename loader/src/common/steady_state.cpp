#include "steady_state.hpp"

namespace zygisk::steady {

bool can_detach(const DetachInputs &inputs) {
    if (!inputs.init_attached || inputs.detach_pending || inputs.attach_retry ||
        inputs.rearm_scheduled || inputs.track_retry_pending) {
        return false;
    }
    if (!inputs.supported || !inputs.zygote_injected || !inputs.daemon_running) return false;
    if (inputs.pending_candidates || inputs.async_injector_pending) return false;
    return inputs.now_ms >= inputs.not_before_ms;
}

bool should_adopt_init_fork(const AdoptForkInputs &inputs) {
    if (inputs.init_attached || inputs.live_watched_zygote) return false;
    // A watched zygote was erased before the next tick updated the public state.
    // It is still a recovery fork, even if the stale state says "injected".
    if (inputs.watched_zygote_seen) return true;
    if (inputs.zygote_injected) return false;
    return inputs.zygote_needs_restart || inputs.rearm_scheduled;
}

bool should_restart_native(bool cleanup_handled, bool native_present, bool fallback_active) {
    return !cleanup_handled && native_present && !fallback_active;
}

}  // namespace zygisk::steady
