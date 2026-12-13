#pragma once

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <unistd.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NEOZYGISK_HIDE_API_VERSION 2
#define NEOZYGISK_HIDE_PROBE_SYMBOL "__neozygisk_hide_api__"

enum NeoZygiskHideCap : uint8_t {
    NEOZYGISK_CAP_VMA_HIDE = 1u << 0,
    NEOZYGISK_CAP_PATH_HIDE = 1u << 1,
    NEOZYGISK_CAP_FD_HIDE = 1u << 2,
};

struct NeoZygiskHideApi {
    uint32_t abi_version;
    /// Open a root-backed hide channel bound to the current process PID.
    /// Must be called while still in preAppSpecialize (zygote domain).
    /// Callers keeping the fd across specialization should pass it to api->exemptFd(fd).
    /// Note: if libzygisk.so may be unloaded later, call the inline neozygisk::*
    /// helpers in this header rather than function pointers inside NeoZygiskHideApi.
    int (*connect_hide)();
    /// Spoof [start, end) in /proc/self/maps (and smaps) as `[anon:<label>]`
    /// (or a pure anonymous mapping when label is nullptr/empty).
    bool (*hide_vma_anon)(int hide_fd, uint64_t start, uint64_t end, const char *label);
    /// Omit [start, end) lines completely from /proc/self/maps and /proc/self/smaps.
    bool (*hide_vma_remove)(int hide_fd, uint64_t start, uint64_t end);
    /// Remove a previously registered VMA rule for [start, end).
    bool (*unhide_vma)(int hide_fd, uint64_t start, uint64_t end);
    /// Clear all VMA rules registered for the current process.
    bool (*clear_vma)(int hide_fd);
    /// Register an absolute path to be hidden from ordinary app UIDs via path_hide.
    bool (*hide_path)(int hide_fd, const char *abs_path);
    /// Query available kernel hide capabilities (bitmask of NeoZygiskHideCap).
    uint8_t (*query_caps)(int hide_fd);
    /// Hide target_fd in /proc/<pid>/fd and sanitize SO_PEERCRED if it is an AF_UNIX socket.
    /// Call in postAppSpecialize (after setuid) if sk_peer_cred should reflect the app UID.
    bool (*hide_fd)(int hide_fd, int target_fd);
    /// Sanitize sk_peer_pid/sk_peer_cred on target_fd AF_UNIX socket to the process's
    /// current credentials without hiding /proc/<pid>/fd. Call after setuid for app UID.
    bool (*sanitize_peercred)(int hide_fd, int target_fd);
    /// Remove a previously registered FD hide rule for target_fd.
    bool (*unhide_fd)(int hide_fd, int target_fd);
};

#ifdef __cplusplus
}
#endif

namespace neozygisk {
namespace detail {

enum HideOp : uint8_t {
    kOpHideVmaAnon = 1,
    kOpHideVmaRemove = 2,
    kOpUnhideVma = 3,
    kOpClearVma = 4,
    kOpHidePath = 5,
    kOpQueryCaps = 6,
    kOpHideFd = 7,
    kOpSanitizePeercred = 8,
    kOpUnhideFd = 9,
};

inline bool WriteExact(int fd, const void *buf, size_t len) {
    const auto *p = static_cast<const uint8_t *>(buf);
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}

inline bool ReadByte(int fd, uint8_t &out) {
    for (;;) {
        ssize_t n = read(fd, &out, 1);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        return n == 1;
    }
}

inline void PutU64Le(uint8_t *dst, uint64_t v) {
    for (int i = 0; i < 8; ++i) dst[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xffu);
}

inline void PutU16Le(uint8_t *dst, uint16_t v) {
    dst[0] = static_cast<uint8_t>(v & 0xffu);
    dst[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
}

inline void PutU32Le(uint8_t *dst, uint32_t v) {
    for (int i = 0; i < 4; ++i) dst[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xffu);
}

}  // namespace detail

/// Probe for the optional NeoZygisk kernel-hiding extension without breaking
/// compatibility with Magisk, ZygiskNext, or ReZygisk (returns nullptr on them).
template <typename ZygiskApi>
inline const NeoZygiskHideApi *ProbeHideApi(ZygiskApi *api) {
    if (api == nullptr) return nullptr;
    void *out = nullptr;
    api->pltHookRegister(0, 0, NEOZYGISK_HIDE_PROBE_SYMBOL, nullptr, &out);
    auto *hide_api = static_cast<const NeoZygiskHideApi *>(out);
    if (hide_api == nullptr || hide_api->abi_version < NEOZYGISK_HIDE_API_VERSION) {
        return nullptr;
    }
    return hide_api;
}

/// Safe to call even after libzygisk.so is unloaded, as long as hide_fd is kept open.
inline bool HideVmaAnon(int hide_fd, uint64_t start, uint64_t end, const char *label) {
    if (hide_fd < 0 || start >= end) return false;
    size_t label_len = label != nullptr ? std::strlen(label) : 0;
    if (label_len > 63) return false;
    uint8_t hdr[1 + 8 + 8 + 1];
    hdr[0] = detail::kOpHideVmaAnon;
    detail::PutU64Le(hdr + 1, start);
    detail::PutU64Le(hdr + 9, end);
    hdr[17] = static_cast<uint8_t>(label_len);
    if (!detail::WriteExact(hide_fd, hdr, sizeof(hdr))) return false;
    if (label_len > 0 && !detail::WriteExact(hide_fd, label, label_len)) return false;
    uint8_t status = 1;
    return detail::ReadByte(hide_fd, status) && status == 0;
}

inline bool HideVmaRemove(int hide_fd, uint64_t start, uint64_t end) {
    if (hide_fd < 0 || start >= end) return false;
    uint8_t buf[1 + 8 + 8];
    buf[0] = detail::kOpHideVmaRemove;
    detail::PutU64Le(buf + 1, start);
    detail::PutU64Le(buf + 9, end);
    if (!detail::WriteExact(hide_fd, buf, sizeof(buf))) return false;
    uint8_t status = 1;
    return detail::ReadByte(hide_fd, status) && status == 0;
}

inline bool UnhideVma(int hide_fd, uint64_t start, uint64_t end) {
    if (hide_fd < 0 || start >= end) return false;
    uint8_t buf[1 + 8 + 8];
    buf[0] = detail::kOpUnhideVma;
    detail::PutU64Le(buf + 1, start);
    detail::PutU64Le(buf + 9, end);
    if (!detail::WriteExact(hide_fd, buf, sizeof(buf))) return false;
    uint8_t status = 1;
    return detail::ReadByte(hide_fd, status) && status == 0;
}

inline bool ClearVma(int hide_fd) {
    if (hide_fd < 0) return false;
    const uint8_t op = detail::kOpClearVma;
    if (!detail::WriteExact(hide_fd, &op, 1)) return false;
    uint8_t status = 1;
    return detail::ReadByte(hide_fd, status) && status == 0;
}

inline bool HidePath(int hide_fd, const char *abs_path) {
    if (hide_fd < 0 || abs_path == nullptr || abs_path[0] != '/') return false;
    const size_t path_len = std::strlen(abs_path);
    if (path_len == 0 || path_len > 255) return false;
    uint8_t hdr[1 + 2];
    hdr[0] = detail::kOpHidePath;
    detail::PutU16Le(hdr + 1, static_cast<uint16_t>(path_len));
    if (!detail::WriteExact(hide_fd, hdr, sizeof(hdr))) return false;
    if (!detail::WriteExact(hide_fd, abs_path, path_len)) return false;
    uint8_t status = 1;
    return detail::ReadByte(hide_fd, status) && status == 0;
}

inline uint8_t QueryCaps(int hide_fd) {
    if (hide_fd < 0) return 0;
    const uint8_t op = detail::kOpQueryCaps;
    if (!detail::WriteExact(hide_fd, &op, 1)) return 0;
    uint8_t caps = 0;
    return detail::ReadByte(hide_fd, caps) ? caps : 0;
}

inline bool HideFd(int hide_fd, int target_fd) {
    if (hide_fd < 0 || target_fd < 0) return false;
    uint8_t buf[1 + 4];
    buf[0] = detail::kOpHideFd;
    detail::PutU32Le(buf + 1, static_cast<uint32_t>(target_fd));
    if (!detail::WriteExact(hide_fd, buf, sizeof(buf))) return false;
    uint8_t status = 1;
    return detail::ReadByte(hide_fd, status) && status == 0;
}

inline bool SanitizePeercred(int hide_fd, int target_fd) {
    if (hide_fd < 0 || target_fd < 0) return false;
    uint8_t buf[1 + 4];
    buf[0] = detail::kOpSanitizePeercred;
    detail::PutU32Le(buf + 1, static_cast<uint32_t>(target_fd));
    if (!detail::WriteExact(hide_fd, buf, sizeof(buf))) return false;
    uint8_t status = 1;
    return detail::ReadByte(hide_fd, status) && status == 0;
}

inline bool UnhideFd(int hide_fd, int target_fd) {
    if (hide_fd < 0 || target_fd < 0) return false;
    uint8_t buf[1 + 4];
    buf[0] = detail::kOpUnhideFd;
    detail::PutU32Le(buf + 1, static_cast<uint32_t>(target_fd));
    if (!detail::WriteExact(hide_fd, buf, sizeof(buf))) return false;
    uint8_t status = 1;
    return detail::ReadByte(hide_fd, status) && status == 0;
}

}  // namespace neozygisk
