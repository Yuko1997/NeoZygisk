/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace kd {

enum class Status {
    READ_OK,
    READ_PARTIAL,
    DENIED,
    MISSING,
    PARSE_ERROR,
    TIMEOUT,
    UNSUPPORTED,
    ERROR,
};

enum class Severity {
    INFO = 0,
    LOW = 1,
    MEDIUM = 2,
    HIGH = 3,
    CRITICAL = 4,
};

const char *statusName(Status status);
const char *severityName(Severity severity);
int severityRank(Severity severity);

struct SourceReport {
    std::string id;
    Status status = Status::ERROR;
    int items = 0;
    long durationMs = 0;
    int errnoValue = 0;
    std::string detail;
};

struct Finding {
    std::string id;
    Severity severity = Severity::INFO;
    std::string confidence;
    std::string domain;
    std::string title;
    std::string detail;
    std::string evidence;
};

struct ProcModule {
    std::string name;
    unsigned long size = 0;
    long refcount = 0;
    std::string deps;
    std::string state;
    std::string address;
    std::string taintFlags;
    bool outOfTree = false;
};

struct SysModule {
    std::string dirName;
    bool loadable = false;
    bool initstatePresent = false;
    bool hiddenCandidate = false;
    bool inProcModules = false;
    std::string initstate;
    std::string version;
    std::string srcversion;
    std::string taint;
    std::string coresize;
    std::string initsize;
    std::string refcnt;
    std::map<std::string, std::string> params;
    std::vector<std::string> paramNames;
};

struct MountEntry {
    int id = 0;
    int parent = 0;
    int major = 0;
    int minor = 0;
    std::string root;
    std::string mountPoint;
    std::string options;
    std::vector<std::string> optional;
    std::string fsType;
    std::string source;
    std::string superOptions;
    bool hasShared = false;
    bool hasMaster = false;
    int sharedId = 0;
    int masterId = 0;
};

struct PlatformInfo {
    std::string manufacturer;
    std::string model;
    std::string device;
    std::string androidRelease;
    std::string abi;
    int sdkInt = 0;
    std::string kernelRelease;
    std::string kernelVersion;
    std::string kernelNode;
    std::string buildFingerprint;
    std::string buildTags;
    std::string securityPatch;
    std::string bootloaderState;
    std::string flashLocked;
    std::string deviceState;
    std::string selinux;
    std::string selinuxContext;
    int tainted = 0;
    std::string taintFlags;
    int kptrRestrict = -1;
    int dmesgRestrict = -1;
    int perfEventParanoid = -1;
    int unprivilegedBpfDisabled = -1;
    int modulesDisabled = -1;
    int randomizeVaSpace = -1;
};

struct ModuleViews {
    std::vector<std::string> procModules;
    int procOutOfTreeCount = 0;
    std::vector<std::string> sysfsModules;
    std::vector<std::string> sysfsLoadableModules;
    int sysfsOutOfTreeCount = 0;
    std::vector<std::string> sysfsOnlyModules;
    std::vector<std::string> procOnlyModules;
    std::vector<std::string> hiddenCandidates;
    std::vector<std::string> kallsymsModuleTags;
    std::vector<std::string> kallsymsHits;
    std::vector<std::string> procSocInfoEntries;
    std::string procSocInfoPath;
    bool procSocInfoExists = false;
    std::vector<std::string> procSocVariants;
    int mountCount = 0;
    int sharedCount = 0;
    int masterCount = 0;
    std::string rootPropagation;
    bool taintOutOfTree = false;
    std::vector<std::string> mountArtifacts;
    std::vector<std::string> mapHits;
    std::vector<std::string> fdhits;
    std::vector<std::string> envHits;
    std::vector<std::string> dataPathHits;
};

struct BaselineReport {
    std::string state;
    std::vector<std::string> addedModules;
    std::vector<std::string> removedModules;
    std::vector<std::string> addedSocEntries;
    std::vector<std::string> removedSocEntries;
    bool taintChanged = false;
};

struct TimingReport {
    double fstatNs = 0.0;
    double fcntlNs = 0.0;
    double faccessNs = 0.0;
    double ratioFstatFcntl = 0.0;
    double ratioFstatFaccess = 0.0;
    bool anomaly = false;
    std::string note;
};

struct Verdict {
    std::string level;
    int score = 0;
    std::string coverage;
    std::string confidence;
    std::string summary;
};

struct Report {
    std::string schemaVersion = "1";
    std::string engineVersion = "1.0.0";
    std::string scanId;
    std::string collectedAt;
    long durationMs = 0;
    std::string appVersion;
    std::string appPackage;
    PlatformInfo platform;
    ModuleViews modules;
    BaselineReport baseline;
    TimingReport timing;
    std::vector<SourceReport> sources;
    std::vector<Finding> findings;
    std::vector<std::string> advisories;
    std::vector<std::string> limitations;
    Verdict verdict;
};

void addSource(Report &report, const SourceReport &source);
void addFinding(Report &report, Finding finding);
void addFinding(Report &report, const std::string &id, Severity severity,
                const std::string &confidence, const std::string &domain,
                const std::string &title, const std::string &detail,
                const std::string &evidence = std::string());
bool hasFinding(const Report &report, const std::string &id);
void sortFindings(Report &report);

}  // namespace kd
