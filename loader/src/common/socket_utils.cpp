#include "socket_utils.hpp"

#include <sys/socket.h>
#include <unistd.h>

#include <cstddef>
#include <cstring>

#include "logging.hpp"

namespace socket_utils {

ssize_t xread(int fd, void* buf, size_t count) {
    size_t read_sz = 0;
    ssize_t ret;
    do {
        ret = read(fd, (std::byte*) buf + read_sz, count - read_sz);
        if (ret < 0) {
            if (errno == EINTR) continue;
            PLOGE("read");
            return ret;
        }
        read_sz += ret;
    } while (read_sz != count && ret != 0);
    if (read_sz != count) {
        PLOGE("read (%zu != %zu)", count, read_sz);
    }
    return read_sz;
}

size_t xwrite(int fd, const void* buf, size_t count) {
    size_t write_sz = 0;
    ssize_t ret;
    do {
        ret = send(fd, static_cast<const std::byte*>(buf) + write_sz, count - write_sz,
                   MSG_NOSIGNAL);
        if (ret < 0) {
            if (errno == EINTR) continue;
            PLOGE("write");
            return write_sz;
        }
        write_sz += ret;
    } while (write_sz != count && ret != 0);
    if (write_sz != count) {
        PLOGE("write (%zu != %zu)", count, write_sz);
    }
    return write_sz;
}

bool recv_fds(int sockfd, std::span<UniqueFd> fds) {
    if (fds.empty() || fds.size() > kMaxFdsPerMessage) return false;

    uint32_t payload;
    iovec iov{.iov_base = &payload, .iov_len = sizeof(payload)};
    alignas(cmsghdr) std::byte control[CMSG_SPACE(kMaxFdsPerMessage * sizeof(int))];
    const size_t control_capacity = CMSG_SPACE(fds.size() * sizeof(int));
    msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    ssize_t received;
    do {
        msg.msg_controllen = control_capacity;
        msg.msg_flags = 0;
        received = recvmsg(sockfd, &msg, MSG_WAITALL | MSG_CMSG_CLOEXEC);
    } while (received < 0 && errno == EINTR);
    if (received < 0) {
        PLOGE("recvmsg");
        return false;
    }

    // The kernel may install a subset of the FDs even when it reports MSG_CTRUNC.
    // Own every descriptor it delivered before deciding whether to accept the record.
    size_t count = 0;
    bool valid = received == static_cast<ssize_t>(sizeof(payload)) && !(msg.msg_flags & MSG_CTRUNC);
    for (auto* cmsg = CMSG_FIRSTHDR(&msg); cmsg != nullptr; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        const size_t offset = reinterpret_cast<const std::byte*>(cmsg) - control;
        if (cmsg->cmsg_len < CMSG_LEN(0) || cmsg->cmsg_len > msg.msg_controllen - offset) {
            valid = false;
            break;
        }
        if (cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS) {
            valid = false;
            continue;
        }
        const size_t length = cmsg->cmsg_len - CMSG_LEN(0);
        if (length % sizeof(int) != 0) valid = false;
        for (size_t i = 0; i < length / sizeof(int); ++i) {
            int fd;
            memcpy(&fd, CMSG_DATA(cmsg) + i * sizeof(fd), sizeof(fd));
            UniqueFd owned(fd);
            if (count < fds.size()) fds[count] = std::move(owned);
            ++count;
        }
    }

    if (!valid || count != fds.size()) {
        for (size_t i = 0; i < count && i < fds.size(); ++i) fds[i] = UniqueFd{};
        LOGE("recv_fds: %zu/%zu descriptors, %zd/%zu data bytes, control truncated: %s",
             count, fds.size(), received, sizeof(payload), (msg.msg_flags & MSG_CTRUNC) ? "yes" : "no");
        return false;
    }
    return true;
}

template <typename T>
inline T read_exact_or(int fd, T fail) {
    T res;
    return sizeof(T) == xread(fd, &res, sizeof(T)) ? res : fail;
}

template <typename T>
inline bool write_exact(int fd, T val) {
    return sizeof(T) == xwrite(fd, &val, sizeof(T));
}

uint8_t read_u8(int fd) { return read_exact_or<uint8_t>(fd, 0); }

uint32_t read_u32(int fd) { return read_exact_or<uint32_t>(fd, 0); }

size_t read_usize(int fd) { return read_exact_or<size_t>(fd, 0); }

bool write_usize(int fd, size_t val) { return write_exact<size_t>(fd, val); }

std::string read_string(int fd) {
    constexpr size_t kMaxSocketString = 1024 * 1024;
    const auto len = read_usize(fd);
    if (len == 0 || len > kMaxSocketString) return {};
    std::string out(len, '\0');
    if (xread(fd, out.data(), len) != static_cast<ssize_t>(len)) {
        return {};
    }
    return out;
}

bool write_u8(int fd, uint8_t val) { return write_exact<uint8_t>(fd, val); }

bool write_u32(int fd, uint32_t val) { return write_exact<uint32_t>(fd, val); }

bool write_string(int fd, std::string_view str) {
    return write_usize(fd, str.size()) && str.size() == xwrite(fd, str.data(), str.size());
}

int recv_fd(int sockfd) {
    UniqueFd fd;
    return recv_fds(sockfd, std::span(&fd, 1)) ? fd.release() : -1;
}
}  // namespace socket_utils
