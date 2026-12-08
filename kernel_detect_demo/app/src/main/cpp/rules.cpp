/* SPDX-License-Identifier: Apache-2.0 */
#include "rules.h"

#include <algorithm>
#include <map>
#include <set>
#include <string>

#include "parsers.h"

namespace kd {

namespace {

bool sourceReadable(const Report &report, const std::string &id) {
    for (const SourceReport &source : report.sources) {
        if (source.id != id) continue;
        return source.status == Status::READ_OK ||
               source.status == Status::READ_PARTIAL;
    }
    return false;
}

bool sourceReadableOrMissing(const Report &report, const std::string &id) {
    for (const SourceReport &source : report.sources) {
        if (source.id != id) continue;
        return source.status == Status::READ_OK ||
               source.status == Status::READ_PARTIAL ||
               source.status == Status::MISSING;
    }
    return false;
}

std::string coverageLevel(const Report &report) {
    const bool proc = sourceReadable(report, "kernel:proc_modules");
    const bool sysfs = sourceReadable(report, "kernel:sys_module");
    const bool mount = sourceReadable(report, "runtime:mountinfo");
    const bool kallsyms = sourceReadable(report, "kernel:kallsyms");
    const bool procSoc =
        sourceReadableOrMissing(report, "kernel:proc_soc_targets") ||
        sourceReadableOrMissing(report, "kernel:proc_soc_info");

    if (proc && sysfs && procSoc && mount) return "HIGH";
    if (procSoc && mount) return "MEDIUM";
    if (mount && (proc || sysfs || kallsyms)) return "MEDIUM";
    return "LOW";
}

void addDirectNameFindings(Report &report) {
    const std::set<std::string> proc(report.modules.procModules.begin(),
                                     report.modules.procModules.end());
    const std::set<std::string> sysfs(report.modules.sysfsModules.begin(),
                                      report.modules.sysfsModules.end());
    if (proc.count("neozygisk_mnt_audit") != 0 ||
        sysfs.count("neozygisk_mnt_audit") != 0) {
        addFinding(report, "KD-NZ-012", Severity::HIGH, "HIGH",
                   "kernel_module",
                   "NeoZygisk mount-audit module is present",
                   "The development mount-audit module exposes a "
                   "neozygisk_mnt_audit entry in the module views.",
                   "proc=" + std::to_string(proc.count("neozygisk_mnt_audit")) +
                       " sysfs=" +
                       std::to_string(sysfs.count("neozygisk_mnt_audit")));
    }
}

void addBuildTagFinding(Report &report) {
    const std::string tags = lowerAscii(report.platform.buildTags);
    if (contains(tags, "test-keys") || contains(tags, "dev-keys")) {
        addFinding(report, "KD-BOOT-007", Severity::LOW, "MEDIUM",
                   "boot_integrity",
                   "System build is not signed with release keys",
                   "Build.TAGS contains test-keys or dev-keys. This is normal "
                   "on engineering builds and emulators, but uncommon on a "
                   "locked production device.",
                   "Build.TAGS=" + report.platform.buildTags);
    }
}

void addHiddenModuleContext(Report &report) {
    if (report.modules.hiddenCandidates.empty()) return;
    std::set<std::string> candidates(report.modules.hiddenCandidates.begin(),
                                     report.modules.hiddenCandidates.end());
    if (candidates.count("soc_info") != 0 ||
        candidates.count("neozygisk_kernel") != 0) {
        return;
    }
    if (!hasFinding(report, "KD-GEN-001")) {
        addFinding(report, "KD-GEN-001", Severity::HIGH, "MEDIUM",
                   "kernel_module",
                   "Hidden loadable module in sysfs",
                   "At least one loadable sysfs module is absent from "
                   "/proc/modules and has no initstate attribute.",
                   joinCsv(report.modules.hiddenCandidates));
    }
}

}  // namespace

void evaluate(Report &report) {
    addDirectNameFindings(report);
    addBuildTagFinding(report);
    addHiddenModuleContext(report);

    int critical = 0;
    int high = 0;
    int medium = 0;
    int low = 0;
    int score = 0;
    std::set<std::string> highDomains;
    for (const Finding &finding : report.findings) {
        switch (finding.severity) {
            case Severity::CRITICAL:
                ++critical;
                score += 100;
                highDomains.insert(finding.domain);
                break;
            case Severity::HIGH:
                ++high;
                score += 55;
                highDomains.insert(finding.domain);
                break;
            case Severity::MEDIUM:
                ++medium;
                score += 25;
                break;
            case Severity::LOW:
                ++low;
                score += 8;
                break;
            case Severity::INFO:
                break;
        }
    }
    score = std::min(score, 100);
    report.verdict.score = score;
    report.verdict.coverage = coverageLevel(report);

    if (critical > 0) {
        report.verdict.level = "R4_CRITICAL";
        report.verdict.confidence = "HIGH";
        report.verdict.summary =
            "Direct NeoZygisk kernel artifacts are visible from an ordinary "
            "app. Treat the environment as compromised.";
    } else if (high > 0) {
        report.verdict.level = "R3_HIGH";
        report.verdict.confidence =
            report.verdict.coverage == "HIGH" ? "HIGH" : "MEDIUM";
        report.verdict.summary =
            "Hidden module evidence or strong environment side channels were "
            "found. The device needs review; this is not a standalone ban "
            "decision.";
    } else if (medium > 0) {
        report.verdict.level = "R2_MEDIUM";
        report.verdict.confidence = "MEDIUM";
        report.verdict.summary =
            "Multiple environment anomalies were found. Combine them with "
            "independent evidence before taking action.";
    } else if (low > 0) {
        report.verdict.level = "R1_LOW";
        report.verdict.confidence = "LOW";
        report.verdict.summary =
            "Only weak environment signals were found. They are not proof of "
            "a kernel module.";
    } else if (report.verdict.coverage != "HIGH") {
        report.verdict.level = "R_UNKNOWN";
        report.verdict.confidence = "LOW";
        report.verdict.summary =
            "At least one critical kernel view was unavailable, so the scan "
            "cannot be treated as clean.";
    } else {
        report.verdict.level = "R0_NORMAL";
        report.verdict.confidence = "MEDIUM";
        report.verdict.summary =
            "Key sources were readable and no NeoZygisk kernel artifact was "
            "found in this userland view.";
    }

    if (!highDomains.empty() && critical == 0 &&
        report.verdict.confidence == "HIGH" && highDomains.size() == 1) {
        report.verdict.confidence = "MEDIUM";
    }

    sortFindings(report);
}

}  // namespace kd
