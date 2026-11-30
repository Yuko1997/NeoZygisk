#include "zygote_identity.hpp"

#include <cstdio>
#include <string_view>
#include <vector>

using zygisk::zygote_identity::ParentKind;

namespace {

int failures = 0;

void expect(bool condition, const char *name) {
    if (condition) return;
    std::fprintf(stderr, "FAIL: %s\n", name);
    ++failures;
}

}  // namespace

int main() {
    constexpr std::string_view exe = "/system/bin/app_process64";
    const std::vector<std::string_view> zygote_argv{"zygote64", "--zygote",
                                                    "--start-system-server"};
    const std::vector<std::string_view> app_argv{"com.example.app"};

    expect(zygisk::zygote_identity::matches(exe, exe, "main", zygote_argv, ParentKind::Init),
           "normal zygote is accepted");
    expect(zygisk::zygote_identity::matches(exe, exe, "main", zygote_argv, ParentKind::Stub),
           "stub child zygote is accepted");
    expect(!zygisk::zygote_identity::matches(exe, exe, "main", app_argv, ParentKind::Init),
           "app cmdline is rejected");
    expect(!zygisk::zygote_identity::matches("/system/bin/other", exe, "main", zygote_argv,
                                             ParentKind::Init),
           "unexpected executable is rejected");
    expect(
        !zygisk::zygote_identity::matches(exe, exe, "system_server", zygote_argv, ParentKind::Stub),
        "system_server comm is rejected");
    expect(!zygisk::zygote_identity::matches(exe, exe, "webview_zygote", zygote_argv,
                                             ParentKind::Init),
           "webview_zygote comm is rejected");
    expect(!zygisk::zygote_identity::matches(exe, exe, "main", zygote_argv, ParentKind::Other),
           "unrelated parent is rejected");

    const std::vector<std::string_view> argv0_zygote{"/system/bin/zygote64"};
    const std::vector<std::string_view> app_process{"app_process64", "--zygote"};
    const std::vector<std::string_view> empty_argv{};
    expect(zygisk::zygote_identity::has_zygote_cmdline(argv0_zygote), "argv0 zygote is recognized");
    expect(zygisk::zygote_identity::has_zygote_cmdline(app_process),
           "--zygote argument is recognized");
    expect(!zygisk::zygote_identity::has_zygote_cmdline(app_argv), "ordinary app argv is rejected");
    expect(!zygisk::zygote_identity::has_zygote_cmdline(empty_argv), "empty argv is rejected");

    return failures == 0 ? 0 : 1;
}
