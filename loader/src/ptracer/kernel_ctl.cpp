#include "kernel_ctl.hpp"
#include "logging.hpp"

#include <sys/prctl.h>
#include <cerrno>
#include <cstring>

namespace kernel_ctl {

namespace {

static_assert(sizeof(nz_ctl_req) == NZ_CTL_REQ_SIZE, "nz_ctl_req ABI size mismatch");

bool invoke(nz_ctl_req &req) {
    req.magic = NZ_CTL_MAGIC;
    req.version = NZ_CTL_ABI_VERSION;
    req.status = NZ_CTL_UNHANDLED;
    prctl(NZ_CTL_PRCTL_OPTION, static_cast<unsigned long>(NZ_CTL_PRCTL_MAGIC),
          reinterpret_cast<unsigned long>(&req), 0UL, 0UL);
    if (req.status == NZ_CTL_UNHANDLED) {
        errno = ENODEV;
        return false;
    }
    if (req.status < 0) {
        errno = -req.status;
        return false;
    }
    return true;
}

}  // namespace

bool ping(uint32_t *caps_out) {
    nz_ctl_req req{};
    req.cmd = NZ_CTL_CMD_PING;
    if (!invoke(req)) return false;
    if (caps_out) *caps_out = static_cast<uint32_t>(req.result);
    return true;
}

int open_lifecycle() {
    nz_ctl_req req{};
    req.cmd = NZ_CTL_CMD_OPEN_LIFECYCLE;
    if (!invoke(req)) return -1;
    return static_cast<int>(req.result);
}

bool read_status(uint32_t target, std::string &out) {
    char buf[4096];
    nz_ctl_req req{};
    req.cmd = NZ_CTL_CMD_READ_STATUS;
    req.target = target;
    req.buf_ptr = reinterpret_cast<uint64_t>(buf);
    req.buf_len = sizeof(buf) - 1;
    if (!invoke(req)) return false;
    const size_t len = req.out_len < sizeof(buf) ? req.out_len : sizeof(buf) - 1;
    if (req.result > static_cast<int64_t>(len)) {
        LOGW("kernel_ctl: status for target %u truncated (%lld > %zu)", target,
             static_cast<long long>(req.result), len);
    }
    out.assign(buf, len);
    return true;
}

bool write_cmd(uint32_t target, const std::string &cmd) {
    if (cmd.empty() || cmd.size() >= 320) {
        errno = EINVAL;
        return false;
    }
    nz_ctl_req req{};
    req.cmd = NZ_CTL_CMD_WRITE_CMD;
    req.target = target;
    req.buf_ptr = reinterpret_cast<uint64_t>(cmd.c_str());
    req.buf_len = static_cast<uint32_t>(cmd.size());
    return invoke(req);
}

bool inject_arm(nz_inject_req &ireq) {
    nz_ctl_req req{};
    req.cmd = NZ_CTL_CMD_INJECT_ARM;
    req.target = NZ_CTL_TARGET_INJECT;
    req.buf_ptr = reinterpret_cast<uint64_t>(&ireq);
    req.buf_len = sizeof(ireq);
    return invoke(req);
}

bool p2_read(int32_t pid, uint64_t remote_va, void *out_buf, uint32_t len) {
    if (!out_buf || len == 0) {
        errno = EINVAL;
        return false;
    }
    nz_p2_read_req preq{};
    preq.pid = pid;
    preq.len = len;
    preq.remote_va = remote_va;
    preq.out_buf = reinterpret_cast<uint64_t>(out_buf);

    nz_ctl_req req{};
    req.cmd = NZ_CTL_CMD_P2_READ;
    req.target = NZ_CTL_TARGET_INJECT;
    req.buf_ptr = reinterpret_cast<uint64_t>(&preq);
    req.buf_len = sizeof(preq);
    return invoke(req);
}

}  // namespace kernel_ctl
