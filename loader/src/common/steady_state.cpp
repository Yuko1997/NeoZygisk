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

bool should_restart_native(bool cleanup_handled, bool native_present, bool fallback_active) {
    return !cleanup_handled && native_present && !fallback_active;
}

}  // namespace zygisk::steady
