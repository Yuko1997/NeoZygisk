#pragma once

#include <algorithm>
#include <cstdio>
#include <memory>
#include <string_view>

inline bool status_content_matches(const char *path, std::string_view expected) {
    std::unique_ptr<FILE, decltype(&std::fclose)> file(std::fopen(path, "rb"), std::fclose);
    if (!file) return false;

    char block[4096];
    while (!expected.empty()) {
        const auto count = std::min(sizeof(block), expected.size());
        if (std::fread(block, 1, count, file.get()) != count ||
            expected.substr(0, count) != std::string_view(block, count)) {
            return false;
        }
        expected.remove_prefix(count);
    }
    return std::fgetc(file.get()) == EOF && !std::ferror(file.get());
}
