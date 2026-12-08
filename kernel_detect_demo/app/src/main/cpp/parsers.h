/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <string>
#include <vector>

#include "model.h"

namespace kd {

struct KallsymsLine {
    std::string address;
    std::string type;
    std::string name;
    std::string module;
    bool addressZero = false;
};

std::string trim(const std::string &value);
std::string lowerAscii(const std::string &value);
bool startsWith(const std::string &value, const std::string &prefix);
bool endsWith(const std::string &value, const std::string &suffix);
bool contains(const std::string &value, const std::string &needle);
std::vector<std::string> splitWhitespace(const std::string &line);
std::vector<std::string> splitCsv(const std::string &value);
std::string joinCsv(const std::vector<std::string> &items);
bool parseLong(const std::string &value, long &out);
bool parseUnsignedLong(const std::string &value, unsigned long &out);
std::string jsonEscape(const std::string &value);
std::string fnv1a64Hex(const std::string &value);
std::string iso8601UtcNow();
std::string unescapeMountField(const std::string &value);
std::string errnoName(int error);

bool parseProcModules(const std::string &text, std::vector<ProcModule> &out,
                      std::string &detail);
bool parseMountInfo(const std::string &text, std::vector<MountEntry> &out,
                    std::string &detail);
bool parseKallsymsLine(const std::string &line, KallsymsLine &out);

}  // namespace kd
