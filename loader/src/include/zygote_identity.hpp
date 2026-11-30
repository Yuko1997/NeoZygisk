#pragma once

#include <string_view>
#include <vector>

namespace zygisk::zygote_identity {

enum class ParentKind {
    Init,
    Stub,
    Other,
};

bool has_zygote_cmdline(const std::vector<std::string_view> &argv);

/// Matches the executable, command line, thread name and parentage expected from either a
/// normal init child or the real zygote behind a stub_zygote process factory.
bool matches(std::string_view executable, std::string_view expected_executable,
             std::string_view comm, const std::vector<std::string_view> &argv,
             ParentKind parent);

}  // namespace zygisk::zygote_identity
