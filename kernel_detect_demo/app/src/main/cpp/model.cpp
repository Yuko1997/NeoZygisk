/* SPDX-License-Identifier: Apache-2.0 */
#include "model.h"

#include <algorithm>

namespace kd {

const char *statusName(Status status) {
    switch (status) {
        case Status::READ_OK: return "READ_OK";
        case Status::READ_PARTIAL: return "READ_PARTIAL";
        case Status::DENIED: return "DENIED";
        case Status::MISSING: return "MISSING";
        case Status::PARSE_ERROR: return "PARSE_ERROR";
        case Status::TIMEOUT: return "TIMEOUT";
        case Status::UNSUPPORTED: return "UNSUPPORTED";
        case Status::ERROR: return "ERROR";
    }
    return "ERROR";
}

const char *severityName(Severity severity) {
    switch (severity) {
        case Severity::INFO: return "INFO";
        case Severity::LOW: return "LOW";
        case Severity::MEDIUM: return "MEDIUM";
        case Severity::HIGH: return "HIGH";
        case Severity::CRITICAL: return "CRITICAL";
    }
    return "INFO";
}

int severityRank(Severity severity) {
    return static_cast<int>(severity);
}

void addSource(Report &report, const SourceReport &source) {
    for (SourceReport &existing : report.sources) {
        if (existing.id == source.id) {
            existing = source;
            return;
        }
    }
    report.sources.push_back(source);
}

bool hasFinding(const Report &report, const std::string &id) {
    for (const Finding &finding : report.findings) {
        if (finding.id == id) return true;
    }
    return false;
}

void addFinding(Report &report, Finding finding) {
    for (Finding &existing : report.findings) {
        if (existing.id != finding.id) continue;
        if (severityRank(finding.severity) > severityRank(existing.severity)) {
            existing.severity = finding.severity;
            existing.confidence = finding.confidence;
            existing.title = finding.title;
            existing.detail = finding.detail;
        }
        if (!finding.evidence.empty() &&
            existing.evidence.find(finding.evidence) == std::string::npos) {
            if (!existing.evidence.empty()) existing.evidence.push_back('\n');
            existing.evidence += finding.evidence;
        }
        return;
    }
    report.findings.push_back(std::move(finding));
}

void addFinding(Report &report, const std::string &id, Severity severity,
                const std::string &confidence, const std::string &domain,
                const std::string &title, const std::string &detail,
                const std::string &evidence) {
    Finding finding;
    finding.id = id;
    finding.severity = severity;
    finding.confidence = confidence;
    finding.domain = domain;
    finding.title = title;
    finding.detail = detail;
    finding.evidence = evidence;
    addFinding(report, std::move(finding));
}

void sortFindings(Report &report) {
    std::stable_sort(report.findings.begin(), report.findings.end(),
                     [](const Finding &left, const Finding &right) {
                         int leftRank = severityRank(left.severity);
                         int rightRank = severityRank(right.severity);
                         if (leftRank != rightRank) return leftRank > rightRank;
                         return left.id < right.id;
                     });
}

}  // namespace kd
