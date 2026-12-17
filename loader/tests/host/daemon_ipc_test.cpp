#include <dirent.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <thread>

#include "daemon.hpp"
#include "logging.hpp"
#include "socket_utils.hpp"
#include "test_util.hpp"

namespace {

using zygiskd::SocketAction;
constexpr size_t kChunk = socket_utils::kMaxFdsPerMessage;

void require_impl(bool ok, const char* expr, int line) {
    if (!ok) {
        std::fflush(stdout);
        std::fprintf(stderr, "IPC test fixture failed at line %d (%s), errno=%d (%s)\n",
                     line, expr, errno, std::strerror(errno));
        std::abort();
    }
}
#define require(ok) require_impl((ok), #ok, __LINE__)

size_t count_open_fds() {
    DIR* dir = opendir("/proc/self/fd");
    require(dir != nullptr);
    size_t count = 0;
    while (readdir(dir) != nullptr) ++count;
    closedir(dir);
    return count;
}

void send_fds(int sock, int fd, size_t count, size_t payload_size = sizeof(uint32_t)) {
    require(count <= kChunk);
    uint32_t payload = 0;
    iovec iov{.iov_base = &payload, .iov_len = payload_size};
    alignas(cmsghdr) char control[CMSG_SPACE(kChunk * sizeof(int))]{};
    msghdr message{};
    message.msg_iov = &iov;
    message.msg_iovlen = 1;
    message.msg_control = control;
    message.msg_controllen = CMSG_SPACE(count * sizeof(int));
    auto* cmsg = CMSG_FIRSTHDR(&message);
    cmsg->cmsg_len = CMSG_LEN(count * sizeof(int));
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    for (size_t i = 0; i < count; ++i) {
        memcpy(CMSG_DATA(cmsg) + i * sizeof(fd), &fd, sizeof(fd));
    }
    require(sendmsg(sock, &message, MSG_NOSIGNAL) == static_cast<ssize_t>(payload_size));
}

void test_descriptor_ownership() {
    section("descriptor ownership on valid, truncated and short messages");
    int sockets[2];
    require(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) == 0);
    UniqueFd reader(sockets[0]), writer(sockets[1]), source(open("/dev/null", O_RDONLY));
    require(source >= 0);
    // Android's first __android_log_write creates a persistent logger socket. Warm it
    // before taking the descriptor baseline so the test measures SCM_RIGHTS ownership.
    LOGE("daemon_ipc_test logger warmup");
    usleep(10000);
    const size_t before = count_open_fds();

    send_fds(writer, source, 3);
    CHECK(socket_utils::recv_fd(reader) == -1);
    CHECK_EQ(std::to_string(count_open_fds()), std::to_string(before));

    send_fds(writer, source, 2);
    std::array<UniqueFd, 2> fds;
    CHECK(socket_utils::recv_fds(reader, fds));
    for (auto& fd : fds) {
        CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC);
        fd = UniqueFd{};
    }

    send_fds(writer, source, 2, 1);
    require(shutdown(writer, SHUT_WR) == 0);
    CHECK(!socket_utils::recv_fds(reader, fds));
    CHECK_EQ(std::to_string(count_open_fds()), std::to_string(before));
}

UniqueFd accept_action(int listener, SocketAction expected) {
    UniqueFd client(accept(listener, nullptr, nullptr));
    require(client >= 0);
    uint8_t action;
    require(socket_utils::xread(client, &action, sizeof(action)) == sizeof(action));
    require(action == static_cast<uint8_t>(expected));
    return client;
}

void test_module_protocol(int listener) {
    section("capability negotiation, legacy compatibility and large snapshots");
    std::thread server([&] {
        auto old_daemon = accept_action(listener, SocketAction::GetCapabilities);
        // A short reply must never enable batching, even if it contains the low bit.
        require(socket_utils::write_u8(old_daemon, 1));
        old_daemon = UniqueFd{};
        for (int i = 0; i < 2; ++i) {
            auto client = accept_action(listener, SocketAction::ReadModules);
            require(socket_utils::write_usize(client, 0));
        }
        auto new_daemon = accept_action(listener, SocketAction::GetCapabilities);
        require(socket_utils::write_u32(new_daemon, 1));
        new_daemon = UniqueFd{};

        auto client = accept_action(listener, SocketAction::ReadModulesBatch);
        constexpr size_t count = 1025;
        require(socket_utils::write_usize(client, count));
        for (size_t i = 0; i < count; ++i) {
            require(socket_utils::write_string(client, std::to_string(i)));
        }
        UniqueFd source(open("/dev/null", O_RDONLY));
        require(source >= 0);
        for (size_t i = 0; i < count; i += kChunk) {
            send_fds(client, source, std::min(count - i, kChunk));
        }
    });

    zygiskd::LoadCapabilities();
    CHECK(zygiskd::ReadModules().empty());
    CHECK(zygiskd::ReadModules().empty());
    zygiskd::LoadCapabilities();
    const auto modules = zygiskd::ReadModules();
    CHECK(modules.size() == 1025);
    for (size_t i = 0; i < modules.size(); ++i) {
        CHECK_EQ(modules[i].name, std::to_string(i));
        CHECK(fcntl(modules[i].memfd, F_GETFD) == FD_CLOEXEC);
    }
    server.join();
}

void test_module_fallback(int listener) {
    section("failed later batch releases the entire partial snapshot before fallback");
    const size_t before = count_open_fds();
    std::thread server([&] {
        auto batch = accept_action(listener, SocketAction::ReadModulesBatch);
        require(socket_utils::write_usize(batch, kChunk + 2));
        for (size_t i = 0; i < kChunk + 2; ++i) {
            require(socket_utils::write_string(batch, std::to_string(i)));
        }
        UniqueFd source(open("/dev/null", O_RDONLY));
        require(source >= 0);
        send_fds(batch, source, kChunk);
        send_fds(batch, source, 1);
        batch = UniqueFd{};

        auto legacy = accept_action(listener, SocketAction::ReadModules);
        require(socket_utils::write_usize(legacy, 1));
        require(socket_utils::write_string(legacy, "legacy"));
        send_fds(legacy, source, 1);
    });
    const auto modules = zygiskd::ReadModules();
    server.join();
    CHECK(modules.size() == 1);
    if (modules.size() == 1) CHECK_EQ(modules[0].name, "legacy");
    CHECK(count_open_fds() == before + modules.size());
}

void test_refresh_timeout(int listener) {
    section("module refresh has a bounded reply wait");
    std::thread server([&] {
        auto client = accept_action(listener, SocketAction::RefreshModules);
        std::this_thread::sleep_for(std::chrono::milliseconds(2500));
        client = UniqueFd{};
    });

    const auto started = std::chrono::steady_clock::now();
    CHECK(!zygiskd::RefreshModules(false));
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - started);
    CHECK(elapsed.count() >= 1500);
    CHECK(elapsed.count() < 3500);
    server.join();
}

void test_cache_namespace_status(int listener) {
    section("a namespace capture only reports success when both views were proven");
    std::thread partial([&] {
        auto client = accept_action(listener, SocketAction::CacheMountNamespace);
        // A daemon that could not prove the clean view answers with a partial mask.
        require(socket_utils::write_u8(client, zygiskd::kNamespaceCachedRoot));
    });
    CHECK(!zygiskd::CacheMountNamespace(4242));
    partial.join();

    std::thread closed([&] {
        // An older daemon did not write a status byte at all; EOF must read as failure.
        accept_action(listener, SocketAction::CacheMountNamespace);
    });
    CHECK(!zygiskd::CacheMountNamespace(4242));
    closed.join();

    std::thread complete([&] {
        auto client = accept_action(listener, SocketAction::CacheMountNamespace);
        require(socket_utils::write_u8(
                client, zygiskd::kNamespaceCachedClean | zygiskd::kNamespaceCachedRoot));
    });
    CHECK(zygiskd::CacheMountNamespace(4242));
    complete.join();

    std::thread kernel_guard([&] {
        auto client = accept_action(listener, SocketAction::CacheMountNamespace);
        // The kernel guard replaces the clean capture; root is still captured.
        require(socket_utils::write_u8(
                client, zygiskd::kNamespaceCachedCleanByKernel | zygiskd::kNamespaceCachedRoot));
    });
    CHECK(zygiskd::CacheMountNamespace(4242));
    kernel_guard.join();
}

void test_kernel_mount_guard_capabilities(int listener) {
    section("kernel mount guard capabilities are visible to the injector");
    std::thread server([&] {
        // LoadCapabilities(), KernelMountGuardActive(), and KernelMountGuardTakeover()
        // each issue a GetCapabilities request so zygote sees live guard state changes.
        for (int i = 0; i < 3; ++i) {
            auto client = accept_action(listener, SocketAction::GetCapabilities);
            require(socket_utils::write_u32(client, (1u << 2) | (1u << 3)));
        }
    });
    zygiskd::LoadCapabilities();
    CHECK(zygiskd::KernelMountGuardActive());
    CHECK(zygiskd::KernelMountGuardTakeover());
    server.join();
}

void test_clean_namespace_status(int listener) {
    section("an in-place cleanup only reports success when the daemon proved it");
    std::thread ok([&] {
        auto client = accept_action(listener, SocketAction::CleanNamespace);
        require(socket_utils::write_u8(client, 1));
    });
    CHECK(zygiskd::CleanNamespaceInPlace(4321));
    ok.join();

    std::thread failed([&] {
        auto client = accept_action(listener, SocketAction::CleanNamespace);
        require(socket_utils::write_u8(client, 0));
    });
    CHECK(!zygiskd::CleanNamespaceInPlace(4321));
    failed.join();
}

void test_nonblocking_zygote_restart(int listener) {
    section("zygote restart notices are queued without blocking on a full listener");
    require(listen(listener, 1) == 0);
    // Bound the test too, so a blocking connect regression fails instead of hanging.
    alarm(5);
    int queued = 0;
    while (queued < 8 && zygiskd::TryZygoteRestart()) ++queued;
    alarm(0);
    CHECK(queued > 0);
    CHECK(queued < 8);
    for (int i = 0; i < queued; ++i) {
        accept_action(listener, SocketAction::ZygoteRestart);
    }
    require(zygiskd::TryZygoteRestart());
    accept_action(listener, SocketAction::ZygoteRestart);
}

}  // namespace

int main() {
    test_descriptor_ownership();
    char directory[] = "/data/local/tmp/neozygisk-ipc-XXXXXX";
    require(mkdtemp(directory) != nullptr);
    const auto path = std::string(directory) + kCPSocketName;
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    require(path.size() < sizeof(address.sun_path));
    memcpy(address.sun_path, path.c_str(), path.size() + 1);
    UniqueFd listener(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
    require(listener >= 0);
    require(bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0);
    require(listen(listener, 8) == 0);

    zygiskd::Init(directory);
    test_module_protocol(listener);
    test_module_fallback(listener);
    test_refresh_timeout(listener);
    test_cache_namespace_status(listener);
    test_kernel_mount_guard_capabilities(listener);
    test_clean_namespace_status(listener);
    test_nonblocking_zygote_restart(listener);
    unlink(path.c_str());
    rmdir(directory);
    return test_summary("daemon_ipc_test");
}
