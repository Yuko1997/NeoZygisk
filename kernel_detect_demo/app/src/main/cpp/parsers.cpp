/* SPDX-License-Identifier: Apache-2.0 */
#include "parsers.h"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <sstream>

namespace kd {

namespace {

bool isSpace(char ch) {
    return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '\f' ||
           ch == '\v';
}

}  // namespace

std::string trim(const std::string &value) {
    size_t begin = 0;
    size_t end = value.size();
    while (begin < end &&
           (isSpace(value[begin]) || value[begin] == '\0')) {
        ++begin;
    }
    while (end > begin &&
           (isSpace(value[end - 1]) || value[end - 1] == '\0')) {
        --end;
    }
    return value.substr(begin, end - begin);
}

std::string lowerAscii(const std::string &value) {
    std::string out = value;
    for (char &ch : out) {
        if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
    }
    return out;
}

bool startsWith(const std::string &value, const std::string &prefix) {
    return value.size() >= prefix.size() &&
           value.compare(0, prefix.size(), prefix) == 0;
}

bool endsWith(const std::string &value, const std::string &suffix) {
    return value.size() >= suffix.size() &&
           value.compare(value.size() - suffix.size(), suffix.size(), suffix) == 0;
}

bool contains(const std::string &value, const std::string &needle) {
    return value.find(needle) != std::string::npos;
}

std::vector<std::string> splitWhitespace(const std::string &line) {
    std::vector<std::string> out;
    size_t index = 0;
    while (index < line.size()) {
        while (index < line.size() && isSpace(line[index])) ++index;
        if (index >= line.size()) break;
        size_t begin = index;
        while (index < line.size() && !isSpace(line[index])) ++index;
        out.push_back(line.substr(begin, index - begin));
    }
    return out;
}

std::vector<std::string> splitCsv(const std::string &value) {
    std::vector<std::string> out;
    size_t begin = 0;
    while (begin <= value.size()) {
        size_t end = value.find(',', begin);
        if (end == std::string::npos) end = value.size();
        std::string item = trim(value.substr(begin, end - begin));
        if (!item.empty()) out.push_back(item);
        if (end == value.size()) break;
        begin = end + 1;
    }
    return out;
}

std::string joinCsv(const std::vector<std::string> &items) {
    std::string out;
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) out.push_back(',');
        out += items[i];
    }
    return out;
}

bool parseLong(const std::string &value, long &out) {
    if (value.empty()) return false;
    char *end = nullptr;
    errno = 0;
    long parsed = std::strtol(value.c_str(), &end, 0);
    if (errno != 0 || end == value.c_str()) return false;
    while (end != nullptr && *end != '\0' && isSpace(*end)) ++end;
    if (end == nullptr || *end != '\0') return false;
    out = parsed;
    return true;
}

bool parseUnsignedLong(const std::string &value, unsigned long &out) {
    if (value.empty()) return false;
    char *end = nullptr;
    errno = 0;
    unsigned long parsed = std::strtoul(value.c_str(), &end, 0);
    if (errno != 0 || end == value.c_str()) return false;
    while (end != nullptr && *end != '\0' && isSpace(*end)) ++end;
    if (end == nullptr || *end != '\0') return false;
    out = parsed;
    return true;
}

std::string jsonEscape(const std::string &value) {
    std::string out;
    out.reserve(value.size() + 16);
    for (unsigned char ch : value) {
        switch (ch) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (ch < 0x20) {
                    char buffer[8];
                    std::snprintf(buffer, sizeof(buffer), "\\u%04x", ch);
                    out += buffer;
                } else {
                    out.push_back(static_cast<char>(ch));
                }
                break;
        }
    }
    return out;
}

std::string fnv1a64Hex(const std::string &value) {
    uint64_t hash = 1469598103934665603ULL;
    for (unsigned char ch : value) {
        hash ^= ch;
        hash *= 1099511628211ULL;
    }
    char buffer[24];
    std::snprintf(buffer, sizeof(buffer), "%016llx",
                  static_cast<unsigned long long>(hash));
    return buffer;
}

std::string iso8601UtcNow() {
    std::time_t now = std::time(nullptr);
    std::tm tm{};
#if defined(_WIN32)
    gmtime_s(&tm, &now);
#else
    gmtime_r(&now, &tm);
#endif
    char buffer[32];
    std::strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", &tm);
    return buffer;
}

std::string unescapeMountField(const std::string &value) {
    std::string out;
    out.reserve(value.size());
    for (size_t i = 0; i < value.size(); ++i) {
        if (value[i] == '\\' && i + 3 < value.size() &&
            value[i + 1] >= '0' && value[i + 1] <= '7' &&
            value[i + 2] >= '0' && value[i + 2] <= '7' &&
            value[i + 3] >= '0' && value[i + 3] <= '7') {
            int decoded = (value[i + 1] - '0') * 64 + (value[i + 2] - '0') * 8 +
                          (value[i + 3] - '0');
            if (decoded > 0) out.push_back(static_cast<char>(decoded));
            i += 3;
            continue;
        }
        out.push_back(value[i]);
    }
    return out;
}

std::string errnoName(int error) {
    if (error <= 0) return std::string();
    const char *name = std::strerror(error);
    return name == nullptr ? std::string() : std::string(name);
}

bool parseProcModules(const std::string &text, std::vector<ProcModule> &out,
                      std::string &detail) {
    out.clear();
    int lines = 0;
    int skipped = 0;
    size_t begin = 0;
    while (begin <= text.size()) {
        size_t end = text.find('\n', begin);
        if (end == std::string::npos) end = text.size();
        std::string line = trim(text.substr(begin, end - begin));
        if (!line.empty()) {
            ++lines;
            std::vector<std::string> tokens = splitWhitespace(line);
            if (tokens.size() < 6) {
                ++skipped;
            } else {
                ProcModule module;
                module.name = tokens[0];
                module.size = 0;
                unsigned long size = 0;
                if (parseUnsignedLong(tokens[1], size)) module.size = size;
                long refcount = 0;
                if (parseLong(tokens[2], refcount)) module.refcount = refcount;
                module.deps = tokens[3];
                module.state = tokens[4];
                module.address = tokens[5];
                for (size_t i = 6; i < tokens.size(); ++i) {
                    if (tokens[i].size() >= 2 && tokens[i].front() == '(' &&
                        tokens[i].back() == ')') {
                        module.taintFlags = tokens[i];
                    }
                }
                module.outOfTree =
                    module.taintFlags.find('O') != std::string::npos;
                if (!module.name.empty()) out.push_back(module);
            }
        }
        if (end == text.size()) break;
        begin = end + 1;
    }

    std::sort(out.begin(), out.end(),
              [](const ProcModule &left, const ProcModule &right) {
                  return left.name < right.name;
              });
    std::ostringstream stream;
    stream << lines << " lines, " << out.size() << " modules";
    if (skipped > 0) stream << ", " << skipped << " malformed";
    detail = stream.str();
    return lines == 0 || !out.empty();
}

bool parseMountInfo(const std::string &text, std::vector<MountEntry> &out,
                    std::string &detail) {
    out.clear();
    int lines = 0;
    int skipped = 0;
    size_t begin = 0;
    while (begin <= text.size()) {
        size_t end = text.find('\n', begin);
        if (end == std::string::npos) end = text.size();
        std::string line = trim(text.substr(begin, end - begin));
        if (!line.empty()) {
            ++lines;
            std::vector<std::string> tokens = splitWhitespace(line);
            size_t separator = tokens.size();
            for (size_t i = 0; i < tokens.size(); ++i) {
                if (tokens[i] == "-") {
                    separator = i;
                    break;
                }
            }
            if (tokens.size() < 7 || separator < 6 ||
                separator + 3 >= tokens.size()) {
                ++skipped;
            } else {
                MountEntry entry;
                long id = 0;
                long parent = 0;
                if (!parseLong(tokens[0], id) || !parseLong(tokens[1], parent)) {
                    ++skipped;
                    if (end == text.size()) break;
                    begin = end + 1;
                    continue;
                }
                entry.id = static_cast<int>(id);
                entry.parent = static_cast<int>(parent);
                size_t colon = tokens[2].find(':');
                unsigned long major = 0;
                unsigned long minor = 0;
                if (colon == std::string::npos ||
                    !parseUnsignedLong(tokens[2].substr(0, colon), major) ||
                    !parseUnsignedLong(tokens[2].substr(colon + 1), minor)) {
                    ++skipped;
                    if (end == text.size()) break;
                    begin = end + 1;
                    continue;
                }
                entry.major = static_cast<int>(major);
                entry.minor = static_cast<int>(minor);
                entry.root = unescapeMountField(tokens[3]);
                entry.mountPoint = unescapeMountField(tokens[4]);
                entry.options = tokens[5];
                for (size_t i = 6; i < separator; ++i) {
                    entry.optional.push_back(tokens[i]);
                    if (startsWith(tokens[i], "shared:")) {
                        long value = 0;
                        if (parseLong(tokens[i].substr(7), value)) {
                            entry.hasShared = true;
                            entry.sharedId = static_cast<int>(value);
                        }
                    } else if (startsWith(tokens[i], "master:")) {
                        long value = 0;
                        if (parseLong(tokens[i].substr(7), value)) {
                            entry.hasMaster = true;
                            entry.masterId = static_cast<int>(value);
                        }
                    }
                }
                entry.fsType = tokens[separator + 1];
                entry.source = tokens[separator + 2];
                for (size_t i = separator + 3; i < tokens.size(); ++i) {
                    if (!entry.superOptions.empty()) entry.superOptions.push_back(' ');
                    entry.superOptions += tokens[i];
                }
                out.push_back(entry);
            }
        }
        if (end == text.size()) break;
        begin = end + 1;
    }

    std::ostringstream stream;
    stream << lines << " lines, " << out.size() << " mounts";
    if (skipped > 0) stream << ", " << skipped << " malformed";
    detail = stream.str();
    return lines == 0 || !out.empty();
}

bool parseKallsymsLine(const std::string &line, KallsymsLine &out) {
    std::vector<std::string> tokens = splitWhitespace(line);
    if (tokens.size() < 3) return false;
    out.address = tokens[0];
    out.type = tokens[1];
    out.name = tokens[2];
    out.module.clear();
    if (tokens.size() >= 4 && tokens.back().size() >= 3 &&
        tokens.back().front() == '[' && tokens.back().back() == ']') {
        out.module = tokens.back().substr(1, tokens.back().size() - 2);
    }
    out.addressZero = true;
    for (char ch : out.address) {
        if (ch != '0') {
            out.addressZero = false;
            break;
        }
    }
    return !out.name.empty();
}

}  // namespace kd
