/* SPDX-License-Identifier: Apache-2.0 */
#include "json_writer.h"

#include <sstream>

#include "parsers.h"

namespace kd {

namespace {

template <typename T>
void writeStringArray(std::ostringstream &stream, const std::vector<T> &items) {
    stream << '[';
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) stream << ',';
        stream << '"' << jsonEscape(items[i]) << '"';
    }
    stream << ']';
}

}  // namespace

std::string reportToJson(const Report &report) {
    std::ostringstream stream;
    stream << '{';
    stream << "\"schemaVersion\":1";
    stream << ",\"engineVersion\":\"" << jsonEscape(report.engineVersion) << '"';
    stream << ",\"scanId\":\"" << jsonEscape(report.scanId) << '"';
    stream << ",\"collectedAt\":\"" << jsonEscape(report.collectedAt) << '"';
    stream << ",\"durationMs\":" << report.durationMs;
    stream << ",\"appPackage\":\"" << jsonEscape(report.appPackage) << '"';
    stream << ",\"appVersion\":\"" << jsonEscape(report.appVersion) << '"';

    stream << ",\"platform\":{";
    stream << "\"manufacturer\":\"" << jsonEscape(report.platform.manufacturer)
           << '"';
    stream << ",\"model\":\"" << jsonEscape(report.platform.model) << '"';
    stream << ",\"device\":\"" << jsonEscape(report.platform.device) << '"';
    stream << ",\"androidRelease\":\""
           << jsonEscape(report.platform.androidRelease) << '"';
    stream << ",\"sdkInt\":" << report.platform.sdkInt;
    stream << ",\"abi\":\"" << jsonEscape(report.platform.abi) << '"';
    stream << ",\"kernelRelease\":\""
           << jsonEscape(report.platform.kernelRelease) << '"';
    stream << ",\"kernelVersion\":\""
           << jsonEscape(report.platform.kernelVersion) << '"';
    stream << ",\"kernelNode\":\"" << jsonEscape(report.platform.kernelNode)
           << '"';
    stream << ",\"buildFingerprint\":\""
           << jsonEscape(report.platform.buildFingerprint) << '"';
    stream << ",\"buildTags\":\"" << jsonEscape(report.platform.buildTags)
           << '"';
    stream << ",\"securityPatch\":\""
           << jsonEscape(report.platform.securityPatch) << '"';
    stream << ",\"bootloaderState\":\""
           << jsonEscape(report.platform.bootloaderState) << '"';
    stream << ",\"flashLocked\":\"" << jsonEscape(report.platform.flashLocked)
           << '"';
    stream << ",\"deviceState\":\"" << jsonEscape(report.platform.deviceState)
           << '"';
    stream << ",\"selinux\":\"" << jsonEscape(report.platform.selinux) << '"';
    stream << ",\"selinuxContext\":\""
           << jsonEscape(report.platform.selinuxContext) << '"';
    stream << ",\"tainted\":" << report.platform.tainted;
    stream << ",\"taintFlags\":\"" << jsonEscape(report.platform.taintFlags)
           << '"';
    stream << ",\"kptrRestrict\":" << report.platform.kptrRestrict;
    stream << ",\"dmesgRestrict\":" << report.platform.dmesgRestrict;
    stream << ",\"perfEventParanoid\":"
           << report.platform.perfEventParanoid;
    stream << ",\"unprivilegedBpfDisabled\":"
           << report.platform.unprivilegedBpfDisabled;
    stream << ",\"modulesDisabled\":" << report.platform.modulesDisabled;
    stream << ",\"randomizeVaSpace\":" << report.platform.randomizeVaSpace;
    stream << '}';

    stream << ",\"verdict\":{";
    stream << "\"level\":\"" << jsonEscape(report.verdict.level) << '"';
    stream << ",\"score\":" << report.verdict.score;
    stream << ",\"coverage\":\"" << jsonEscape(report.verdict.coverage) << '"';
    stream << ",\"confidence\":\"" << jsonEscape(report.verdict.confidence)
           << '"';
    stream << ",\"summary\":\"" << jsonEscape(report.verdict.summary) << '"';
    stream << '}';

    stream << ",\"sources\":[";
    for (size_t i = 0; i < report.sources.size(); ++i) {
        const SourceReport &source = report.sources[i];
        if (i > 0) stream << ',';
        stream << '{';
        stream << "\"id\":\"" << jsonEscape(source.id) << '"';
        stream << ",\"status\":\"" << statusName(source.status) << '"';
        stream << ",\"items\":" << source.items;
        stream << ",\"durationMs\":" << source.durationMs;
        stream << ",\"errno\":" << source.errnoValue;
        stream << ",\"detail\":\"" << jsonEscape(source.detail) << '"';
        stream << '}';
    }
    stream << ']';

    stream << ",\"findings\":[";
    for (size_t i = 0; i < report.findings.size(); ++i) {
        const Finding &finding = report.findings[i];
        if (i > 0) stream << ',';
        stream << '{';
        stream << "\"id\":\"" << jsonEscape(finding.id) << '"';
        stream << ",\"severity\":\"" << severityName(finding.severity) << '"';
        stream << ",\"confidence\":\"" << jsonEscape(finding.confidence) << '"';
        stream << ",\"domain\":\"" << jsonEscape(finding.domain) << '"';
        stream << ",\"title\":\"" << jsonEscape(finding.title) << '"';
        stream << ",\"detail\":\"" << jsonEscape(finding.detail) << '"';
        stream << ",\"evidence\":\"" << jsonEscape(finding.evidence) << '"';
        stream << '}';
    }
    stream << ']';

    stream << ",\"moduleViews\":{";
    stream << "\"procModules\":";
    writeStringArray(stream, report.modules.procModules);
    stream << ",\"procOutOfTreeCount\":"
           << report.modules.procOutOfTreeCount;
    stream << ",\"sysfsModules\":";
    writeStringArray(stream, report.modules.sysfsModules);
    stream << ",\"sysfsLoadableModules\":";
    writeStringArray(stream, report.modules.sysfsLoadableModules);
    stream << ",\"sysfsOutOfTreeCount\":"
           << report.modules.sysfsOutOfTreeCount;
    stream << ",\"sysfsOnlyModules\":";
    writeStringArray(stream, report.modules.sysfsOnlyModules);
    stream << ",\"procOnlyModules\":";
    writeStringArray(stream, report.modules.procOnlyModules);
    stream << ",\"hiddenCandidates\":";
    writeStringArray(stream, report.modules.hiddenCandidates);
    stream << ",\"kallsymsModuleTags\":";
    writeStringArray(stream, report.modules.kallsymsModuleTags);
    stream << ",\"kallsymsHits\":";
    writeStringArray(stream, report.modules.kallsymsHits);
    stream << ",\"procSocInfoEntries\":";
    writeStringArray(stream, report.modules.procSocInfoEntries);
    stream << ",\"procSocInfoPath\":\""
           << jsonEscape(report.modules.procSocInfoPath) << '"';
    stream << ",\"procSocInfoExists\":"
           << (report.modules.procSocInfoExists ? "true" : "false");
    stream << ",\"procSocVariants\":";
    writeStringArray(stream, report.modules.procSocVariants);
    stream << ",\"mountCount\":" << report.modules.mountCount;
    stream << ",\"sharedCount\":" << report.modules.sharedCount;
    stream << ",\"masterCount\":" << report.modules.masterCount;
    stream << ",\"rootPropagation\":\""
           << jsonEscape(report.modules.rootPropagation) << '"';
    stream << ",\"taintOutOfTree\":"
           << (report.modules.taintOutOfTree ? "true" : "false");
    stream << ",\"mountArtifacts\":";
    writeStringArray(stream, report.modules.mountArtifacts);
    stream << ",\"mapHits\":";
    writeStringArray(stream, report.modules.mapHits);
    stream << ",\"fdHits\":";
    writeStringArray(stream, report.modules.fdhits);
    stream << ",\"envHits\":";
    writeStringArray(stream, report.modules.envHits);
    stream << ",\"dataPathHits\":";
    writeStringArray(stream, report.modules.dataPathHits);
    stream << '}';

    stream << ",\"baseline\":{";
    stream << "\"state\":\"" << jsonEscape(report.baseline.state) << '"';
    stream << ",\"addedModules\":";
    writeStringArray(stream, report.baseline.addedModules);
    stream << ",\"removedModules\":";
    writeStringArray(stream, report.baseline.removedModules);
    stream << ",\"addedSocEntries\":";
    writeStringArray(stream, report.baseline.addedSocEntries);
    stream << ",\"removedSocEntries\":";
    writeStringArray(stream, report.baseline.removedSocEntries);
    stream << ",\"taintChanged\":"
           << (report.baseline.taintChanged ? "true" : "false");
    stream << '}';

    stream << ",\"timing\":{";
    stream << "\"fstatNs\":" << report.timing.fstatNs;
    stream << ",\"fcntlNs\":" << report.timing.fcntlNs;
    stream << ",\"faccessNs\":" << report.timing.faccessNs;
    stream << ",\"ratioFstatFcntl\":" << report.timing.ratioFstatFcntl;
    stream << ",\"ratioFstatFaccess\":" << report.timing.ratioFstatFaccess;
    stream << ",\"anomaly\":"
           << (report.timing.anomaly ? "true" : "false");
    stream << ",\"note\":\"" << jsonEscape(report.timing.note) << '"';
    stream << '}';

    stream << ",\"advisories\":";
    writeStringArray(stream, report.advisories);
    stream << ",\"limitations\":";
    writeStringArray(stream, report.limitations);
    stream << '}';
    return stream.str();
}

}  // namespace kd
