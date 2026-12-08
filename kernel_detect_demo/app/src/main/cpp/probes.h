/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <string>

#include "model.h"

namespace kd {

struct ScanContext {
    std::string filesDir;
    int sdkInt = 0;
    std::string manufacturer;
    std::string model;
    std::string device;
    std::string androidRelease;
    std::string buildFingerprint;
    std::string buildTags;
    std::string securityPatch;
};

Report runProbes(const ScanContext &context);

}  // namespace kd
