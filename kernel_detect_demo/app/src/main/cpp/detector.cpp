/* SPDX-License-Identifier: Apache-2.0 */
#include "detector.h"

#include <chrono>
#include <cstdio>
#include <string>
#include <unistd.h>

#include "parsers.h"
#include "rules.h"

namespace kd {

Report runScan(const ScanContext &context) {
    using Clock = std::chrono::steady_clock;
    const Clock::time_point start = Clock::now();
    Report report = runProbes(context);

    char seed[128];
    std::snprintf(seed, sizeof(seed), "%ld:%s:%d", static_cast<long>(getpid()),
                  report.collectedAt.c_str(), report.platform.sdkInt);
    report.scanId = fnv1a64Hex(std::string(seed) + report.platform.kernelRelease +
                               report.platform.model);
    report.durationMs = static_cast<long>(
        std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() -
                                                              start)
            .count());
    evaluate(report);
    return report;
}

}  // namespace kd
