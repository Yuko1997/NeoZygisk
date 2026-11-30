#include "zygote_identity.hpp"

namespace zygisk::zygote_identity {

bool has_zygote_cmdline(const std::vector<std::string_view> &argv) {
    if (argv.empty()) return false;

    std::string_view name = argv.front();
    if (auto slash = name.rfind('/'); slash != std::string_view::npos) {
        name.remove_prefix(slash + 1);
    }
    if (name.starts_with("zygote")) return true;
    for (const auto arg : argv) {
        if (arg == "--zygote") return true;
    }
    return false;
}

bool matches(std::string_view executable, std::string_view expected_executable,
             std::string_view comm, const std::vector<std::string_view> &argv,
             ParentKind parent) {
    if (executable != expected_executable || comm != "main") return false;
    if (parent == ParentKind::Other) return false;
    return has_zygote_cmdline(argv);
}

}  // namespace zygisk::zygote_identity
