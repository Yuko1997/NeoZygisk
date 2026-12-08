/* SPDX-License-Identifier: Apache-2.0 */
#include "probes.h"

#include <fcntl.h>
#include <linux/stat.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include "parsers.h"

#ifndef STATX_MNT_ID
#define STATX_MNT_ID 0x00001000U
#endif

namespace kd {

namespace {

using Clock = std::chrono::steady_clock;

constexpr size_t kMaxProcModules = 512 * 1024;
constexpr size_t kMaxKallsyms = 16 * 1024 * 1024;
constexpr size_t kMaxMountInfo = 4 * 1024 * 1024;
constexpr size_t kMaxMaps = 16 * 1024 * 1024;
constexpr size_t kMaxEnviron = 256 * 1024;
constexpr int kMaxSysfsEntries = 4096;
constexpr int kMaxParamsPerModule = 96;
constexpr int kMaxProcDirs = 512;
constexpr int kMaxProcEntries = 96;

struct ReadResult {
    Status status = Status::ERROR;
    std::string data;
    int error = 0;
    bool truncated = false;
};

struct StatInfo {
    bool exists = false;
    bool isDir = false;
    bool isFile = false;
    bool isSymlink = false;
    unsigned int mode = 0;
    unsigned int uid = 0;
    unsigned int gid = 0;
    unsigned long long ino = 0;
    unsigned long long size = 0;
    unsigned int mntId = 0;
    int error = 0;
};

struct DirListing {
    Status status = Status::ERROR;
    std::vector<std::string> names;
    int error = 0;
    bool truncated = false;
};

struct LinuxDirent64 {
    uint64_t d_ino;
    int64_t d_off;
    unsigned short d_reclen;
    unsigned char d_type;
    char d_name[1];
};

long elapsedMs(Clock::time_point start) {
    return static_cast<long>(
        std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() -
                                                              start)
            .count());
}

Status statusFromErrno(int error) {
    switch (error) {
        case 0: return Status::READ_OK;
        case ENOENT:
        case ENOTDIR: return Status::MISSING;
        case EACCES:
        case EPERM: return Status::DENIED;
        case ETIMEDOUT: return Status::TIMEOUT;
        case ENOSYS:
        case EOPNOTSUPP: return Status::UNSUPPORTED;
        default: return Status::ERROR;
    }
}

int openRead(const std::string &path) {
    return static_cast<int>(syscall(SYS_openat, AT_FDCWD, path.c_str(),
                                    O_RDONLY | O_CLOEXEC, 0));
}

ReadResult readFileLimited(const std::string &path, size_t maxBytes) {
    ReadResult result;
    int fd = openRead(path);
    if (fd < 0) {
        result.status = statusFromErrno(errno);
        result.error = errno;
        return result;
    }

    result.data.resize(maxBytes);
    size_t total = 0;
    while (total < maxBytes) {
        size_t want = std::min<size_t>(64 * 1024, maxBytes - total);
        ssize_t got = syscall(SYS_read, fd, result.data.data() + total, want);
        if (got < 0) {
            if (errno == EINTR) continue;
            result.status = statusFromErrno(errno);
            result.error = errno;
            syscall(SYS_close, fd);
            result.data.clear();
            return result;
        }
        if (got == 0) break;
        total += static_cast<size_t>(got);
    }
    bool truncated = total == maxBytes;
    syscall(SYS_close, fd);
    result.data.resize(total);
    result.truncated = truncated;
    result.status = truncated ? Status::READ_PARTIAL : Status::READ_OK;
    return result;
}

DirListing listDir(const std::string &path, int maxEntries) {
    DirListing result;
    int fd = static_cast<int>(syscall(SYS_openat, AT_FDCWD, path.c_str(),
                                      O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0));
    if (fd < 0) {
        result.status = statusFromErrno(errno);
        result.error = errno;
        return result;
    }

    std::vector<char> buffer(32 * 1024);
    bool truncated = false;
    for (;;) {
        long got = syscall(SYS_getdents64, fd, buffer.data(), buffer.size());
        if (got < 0) {
            if (errno == EINTR) continue;
            result.status = statusFromErrno(errno);
            result.error = errno;
            syscall(SYS_close, fd);
            return result;
        }
        if (got == 0) break;
        long offset = 0;
        while (offset < got) {
            auto *entry =
                reinterpret_cast<LinuxDirent64 *>(buffer.data() + offset);
            if (entry->d_reclen == 0 || offset + entry->d_reclen > got) break;
            const char *name = reinterpret_cast<const char *>(entry) +
                               offsetof(LinuxDirent64, d_name);
            size_t maxName =
                entry->d_reclen - offsetof(LinuxDirent64, d_name);
            size_t length = strnlen(name, maxName);
            std::string value(name, length);
            if (value != "." && value != ".." && !value.empty()) {
                result.names.push_back(value);
                if (static_cast<int>(result.names.size()) >= maxEntries) {
                    truncated = true;
                    break;
                }
            }
            offset += entry->d_reclen;
        }
        if (truncated) break;
    }
    syscall(SYS_close, fd);
    result.truncated = truncated;
    result.status = truncated ? Status::READ_PARTIAL : Status::READ_OK;
    return result;
}

StatInfo statPath(const std::string &path, bool follow = true) {
    StatInfo info;
    struct statx stx {};
    int flags = follow ? 0 : AT_SYMLINK_NOFOLLOW;
    long ret = syscall(SYS_statx, AT_FDCWD, path.c_str(), flags,
                       STATX_BASIC_STATS | STATX_MNT_ID, &stx);
    if (ret == 0) {
        info.exists = true;
        info.mode = stx.stx_mode;
        info.uid = stx.stx_uid;
        info.gid = stx.stx_gid;
        info.ino = stx.stx_ino;
        info.size = stx.stx_size;
        info.mntId = stx.stx_mnt_id;
        info.isDir = S_ISDIR(stx.stx_mode);
        info.isFile = S_ISREG(stx.stx_mode);
        info.isSymlink = S_ISLNK(stx.stx_mode);
        return info;
    }
    if (errno != ENOSYS) {
        info.error = errno;
        return info;
    }

    struct stat st {};
    ret = fstatat(AT_FDCWD, path.c_str(), &st, flags);
    if (ret == 0) {
        info.exists = true;
        info.mode = st.st_mode;
        info.uid = st.st_uid;
        info.gid = st.st_gid;
        info.ino = st.st_ino;
        info.size = static_cast<unsigned long long>(st.st_size);
        info.isDir = S_ISDIR(st.st_mode);
        info.isFile = S_ISREG(st.st_mode);
        info.isSymlink = S_ISLNK(st.st_mode);
        return info;
    }
    info.error = errno;
    return info;
}

Status readLink(const std::string &path, std::string &target, int &error) {
    char buffer[4096];
    long got = syscall(SYS_readlinkat, AT_FDCWD, path.c_str(), buffer,
                       sizeof(buffer) - 1);
    if (got < 0) {
        error = errno;
        return statusFromErrno(errno);
    }
    target.assign(buffer, static_cast<size_t>(got));
    error = 0;
    return got == static_cast<long>(sizeof(buffer) - 1) ? Status::READ_PARTIAL
                                                        : Status::READ_OK;
}

int readIntFile(const std::string &path, int &value, Status &status) {
    ReadResult read = readFileLimited(path, 128);
    status = read.status;
    if (read.status != Status::READ_OK &&
        read.status != Status::READ_PARTIAL) {
        value = -1;
        return read.error;
    }
    long parsed = 0;
    if (!parseLong(trim(read.data), parsed)) {
        status = Status::PARSE_ERROR;
        value = -1;
        return 0;
    }
    value = static_cast<int>(parsed);
    return 0;
}

void addSimpleSource(Report &report, const std::string &id, Status status,
                     int items, Clock::time_point start, int error,
                     const std::string &detail) {
    SourceReport source;
    source.id = id;
    source.status = status;
    source.items = items;
    source.durationMs = elapsedMs(start);
    source.errnoValue = error;
    source.detail = detail;
    addSource(report, source);
}

bool sourceReadable(const Report &report, const std::string &id) {
    for (const SourceReport &source : report.sources) {
        if (source.id != id) continue;
        return source.status == Status::READ_OK ||
               source.status == Status::READ_PARTIAL;
    }
    return false;
}

bool isSuspiciousModuleName(const std::string &name) {
    const std::string lower = lowerAscii(name);
    static const char *tokens[] = {
        "neozygisk", "zygisk", "kpatch", "kernelsu", "ksu", "susfs",
        "apatch",    "magisk", "lkm_neko", "soc_info", "mnt_guard",
        "path_hide", "rootkit", "hide",
    };
    for (const char *token : tokens) {
        if (contains(lower, token)) return true;
    }
    return false;
}

bool isSuspiciousToken(const std::string &value) {
    const std::string lower = lowerAscii(value);
    static const char *tokens[] = {
        "neozygisk", "zygisk", "kpatch", "kernelsu", "ksu", "susfs",
        "apatch",    "magisk", "lkm_neko", "rootkit", "root_hide",
        "hide_module", "mnt_guard", "path_hide",
    };
    for (const char *token : tokens) {
        if (contains(lower, token)) return true;
    }
    return false;
}

std::string modeString(unsigned int mode) {
    char buffer[16];
    std::snprintf(buffer, sizeof(buffer), "%04o", mode & 07777);
    return buffer;
}

bool extractProperty(const std::string &text, const std::string &key,
                     std::string &out) {
    size_t position = 0;
    while ((position = text.find(key, position)) != std::string::npos) {
        if (position > 0) {
            char previous = text[position - 1];
            if (previous != ' ' && previous != '\t' && previous != '\n' &&
                previous != '\r' && previous != ';' && previous != '\0') {
                position += key.size();
                continue;
            }
        }
        size_t index = position + key.size();
        while (index < text.size() &&
               (text[index] == ' ' || text[index] == '\t')) {
            ++index;
        }
        if (index >= text.size() || text[index] != '=') {
            position += key.size();
            continue;
        }
        ++index;
        while (index < text.size() &&
               (text[index] == ' ' || text[index] == '\t')) {
            ++index;
        }
        std::string value;
        if (index < text.size() &&
            (text[index] == '"' || text[index] == '\'')) {
            const char quote = text[index++];
            while (index < text.size() && text[index] != quote &&
                   text[index] != '\n') {
                value.push_back(text[index++]);
            }
        } else {
            while (index < text.size() && text[index] != ' ' &&
                   text[index] != '\t' && text[index] != '\n' &&
                   text[index] != '\r' && text[index] != ';') {
                value.push_back(text[index++]);
            }
        }
        out = value;
        return true;
    }
    return false;
}

std::string decodeTaint(int value) {
    struct Flag {
        int bit;
        char letter;
    };
    static const Flag flags[] = {
        {1, 'P'},       {2, 'F'},       {4, 'S'},       {8, 'R'},
        {16, 'M'},      {32, 'B'},      {64, 'U'},      {128, 'D'},
        {256, 'A'},     {512, 'W'},     {1024, 'C'},    {2048, 'I'},
        {4096, 'O'},    {8192, 'E'},    {16384, 'L'},   {32768, 'K'},
        {65536, 'X'},   {131072, 'T'},  {262144, 'N'},  {524288, 'J'},
        {1048576, 'Z'},
    };
    std::string out;
    for (const Flag &flag : flags) {
        if ((value & flag.bit) != 0) out.push_back(flag.letter);
    }
    return out;
}

void addKnownEntryFindings(Report &report,
                           const std::vector<std::string> &entries) {
    std::set<std::string> known = {"cpu", "cores", "chip_id", "revision"};
    int hits = 0;
    bool hasChipId = false;
    for (const std::string &entry : entries) {
        if (known.count(entry) != 0) ++hits;
        if (entry == "chip_id") hasChipId = true;
    }
    if (hits == 0) return;

    std::string evidence = "/proc/soc_info entries: ";
    evidence += joinCsv(entries);
    if (hits >= 3 && hasChipId) {
        addFinding(report, "KD-NZ-001", Severity::CRITICAL, "HIGH",
                   "kernel_module",
                   "NeoZygisk kernel proc root is visible",
                   "A root-only proc directory with the NeoZygisk feature "
                   "entry set (cpu/cores/chip_id/revision) is present in the "
                   "ordinary app view.",
                   evidence);
    } else {
        addFinding(report, "KD-NZ-005", Severity::HIGH, "MEDIUM",
                   "kernel_module",
                   "Partial NeoZygisk proc root fingerprint",
                   "A root-only proc directory contains one or more "
                   "NeoZygisk-style feature entries. This is a direct "
                   "artifact, but the enabled feature set is incomplete.",
                   evidence);
    }
}

}  // namespace

// ---------------------------------------------------------------------------
// Probes
// ---------------------------------------------------------------------------

namespace {

void probeUname(Report &report, const ScanContext &context) {
    Clock::time_point start = Clock::now();
    const std::string startText = report.collectedAt;
    (void) startText;

    report.platform.manufacturer = context.manufacturer;
    report.platform.model = context.model;
    report.platform.device = context.device;
    report.platform.androidRelease = context.androidRelease;
    report.platform.sdkInt = context.sdkInt;
    report.platform.buildFingerprint = context.buildFingerprint;
    report.platform.buildTags = context.buildTags;
    report.platform.securityPatch = context.securityPatch;
#if defined(__aarch64__)
    report.platform.abi = "arm64-v8a";
#elif defined(__x86_64__)
    report.platform.abi = "x86_64";
#elif defined(__arm__)
    report.platform.abi = "armeabi-v7a";
#else
    report.platform.abi = "unknown";
#endif

    struct utsname uts {};
    Status status = Status::READ_OK;
    std::string detail;
    if (uname(&uts) == 0) {
        report.platform.kernelRelease = uts.release;
        report.platform.kernelVersion = uts.version;
        report.platform.kernelNode = uts.nodename;
        detail = std::string("release=") + uts.release;
    } else {
        status = statusFromErrno(errno);
        detail = "uname failed";
    }

    ReadResult version = readFileLimited("/proc/version", 4096);
    ReadResult osrelease =
        readFileLimited("/proc/sys/kernel/osrelease", 512);
    std::string versionText = trim(version.data);
    std::string osreleaseText = trim(osrelease.data);
    if (!osreleaseText.empty() && !report.platform.kernelRelease.empty() &&
        osreleaseText != report.platform.kernelRelease) {
        addFinding(report, "KD-BOOT-004", Severity::LOW, "MEDIUM",
                   "kernel_identity",
                   "Kernel identity views disagree",
                   "uname(2) and /proc/sys/kernel/osrelease returned "
                   "different release strings.",
                   "uname=" + report.platform.kernelRelease +
                       " osrelease=" + osreleaseText);
    }
    if (!versionText.empty() &&
        !contains(lowerAscii(versionText),
                  lowerAscii(report.platform.kernelRelease))) {
        addFinding(report, "KD-BOOT-004", Severity::LOW, "LOW",
                   "kernel_identity",
                   "Kernel identity views disagree",
                   "/proc/version does not contain the uname release string. "
                   "This can be normal on some vendor kernels, so it is only "
                   "a weak consistency signal.",
                   "/proc/version=" + versionText);
    }
    if (isSuspiciousToken(versionText)) {
        addFinding(report, "KD-BOOT-010", Severity::MEDIUM, "MEDIUM",
                   "kernel_identity",
                   "Kernel version contains a root-framework token",
                   "/proc/version contains a token associated with a custom "
                   "or root-manager kernel.",
                   versionText);
    }

    std::ostringstream stream;
    stream << detail;
    if (!versionText.empty()) stream << ", /proc/version readable";
    if (!osreleaseText.empty()) stream << ", osrelease=" << osreleaseText;
    addSimpleSource(report, "platform:uname", status, 1, start, 0,
                    stream.str());
}

void probeProcModules(Report &report) {
    Clock::time_point start = Clock::now();
    ReadResult read = readFileLimited("/proc/modules", kMaxProcModules);
    if (read.status != Status::READ_OK &&
        read.status != Status::READ_PARTIAL) {
        addSimpleSource(report, "kernel:proc_modules", read.status, 0, start,
                        read.error, "cannot read /proc/modules");
        return;
    }

    std::vector<ProcModule> modules;
    std::string detail;
    if (!parseProcModules(read.data, modules, detail)) {
        addSimpleSource(report, "kernel:proc_modules", Status::PARSE_ERROR, 0,
                        start, 0, "no parseable /proc/modules lines");
        return;
    }

    int outOfTree = 0;
    for (const ProcModule &module : modules) {
        report.modules.procModules.push_back(module.name);
        if (module.outOfTree) ++outOfTree;
        if (module.name == "neozygisk_kernel" ||
            module.name == "neozygisk_mnt_audit") {
            addFinding(report, "KD-NZ-008", Severity::HIGH, "HIGH",
                       "kernel_module",
                       "NeoZygisk kernel module is listed in /proc/modules",
                       "The runtime module is not hiding itself from the "
                       "ordinary module list.",
                       module.name + " state=" + module.state + " taint=" +
                           module.taintFlags);
        }
        if (module.name == "kernelsu" || module.name == "kpatch" ||
            module.name == "susfs") {
            addFinding(report, "KD-ROOT-004", Severity::MEDIUM, "HIGH",
                       "root_environment",
                       "Root-manager kernel module is visible",
                       "A module associated with a root manager is listed in "
                       "/proc/modules.",
                       module.name);
        }
    }
    report.modules.procOutOfTreeCount = outOfTree;
    std::sort(report.modules.procModules.begin(),
              report.modules.procModules.end());
    std::ostringstream stream;
    stream << detail << ", out_of_tree=" << outOfTree;
    if (read.truncated) stream << ", truncated";
    addSimpleSource(report, "kernel:proc_modules", read.status,
                    static_cast<int>(modules.size()), start, 0, stream.str());
}

void probeSysModule(Report &report) {
    Clock::time_point start = Clock::now();
    DirListing listing = listDir("/sys/module", kMaxSysfsEntries);
    if (listing.status != Status::READ_OK &&
        listing.status != Status::READ_PARTIAL) {
        addSimpleSource(report, "kernel:sys_module", listing.status, 0, start,
                        listing.error, "cannot list /sys/module");
        return;
    }

    const bool procReadable = sourceReadable(report, "kernel:proc_modules");
    const std::set<std::string> procSet(report.modules.procModules.begin(),
                                        report.modules.procModules.end());
    std::set<std::string> loadableSet;
    std::set<std::string> sysfsSet;
    int loadableCount = 0;
    int outOfTreeCount = 0;
    int hiddenCount = 0;
    int paramModules = 0;

    for (const std::string &name : listing.names) {
        sysfsSet.insert(name);
        report.modules.sysfsModules.push_back(name);
        const std::string base = "/sys/module/" + name;

        StatInfo coresize = statPath(base + "/coresize");
        StatInfo srcversion = statPath(base + "/srcversion");
        StatInfo initstate = statPath(base + "/initstate");
        const bool loadable = coresize.exists || srcversion.exists;
        if (!loadable) continue;

        ++loadableCount;
        loadableSet.insert(name);
        report.modules.sysfsLoadableModules.push_back(name);

        const bool inProc = procReadable && procSet.count(name) != 0;
        const bool initstateMissing =
            !initstate.exists && initstate.error == ENOENT;
        const bool hiddenCandidate = initstateMissing;
        if (hiddenCandidate) ++hiddenCount;

        ReadResult version = readFileLimited(base + "/version", 256);
        ReadResult taint = readFileLimited(base + "/taint", 256);
        const std::string versionText = trim(version.data);
        const std::string taintText = trim(taint.data);
        if (contains(taintText, "O")) ++outOfTreeCount;

        if (procReadable && !inProc) {
            report.modules.sysfsOnlyModules.push_back(name);
            if (hiddenCandidate) report.modules.hiddenCandidates.push_back(name);
        }

        bool readParams = hiddenCandidate || !inProc ||
                          isSuspiciousModuleName(name);
        if (readParams) {
            DirListing params = listDir(base + "/parameters", kMaxParamsPerModule);
            if (params.status == Status::READ_OK ||
                params.status == Status::READ_PARTIAL) {
                ++paramModules;
                std::map<std::string, std::string> values;
                for (const std::string &param : params.names) {
                    ReadResult value =
                        readFileLimited(base + "/parameters/" + param, 2048);
                    if (value.status == Status::READ_OK ||
                        value.status == Status::READ_PARTIAL) {
                        values[param] = trim(value.data);
                    }
                }
                if (!values.empty()) {
                    std::ostringstream evidence;
                    evidence << "/sys/module/" << name << "/parameters";
                    for (const auto &entry : values) {
                        evidence << " " << entry.first << "="
                                 << (entry.second.empty() ? "<empty>"
                                                          : entry.second);
                    }
                    const bool hasPathHide = values.count("path_hide") != 0;
                    const bool hasMntGuard = values.count("mnt_guard") != 0;
                    const bool hasTargetPath =
                        values.count("target_path") != 0;
                    const bool hasHideModule =
                        values.count("hide_module") != 0;
                    bool valueHasNeozygisk = false;
                    bool valueHasRootToken = false;
                    for (const auto &entry : values) {
                        if (contains(lowerAscii(entry.second), "neozygisk") ||
                            contains(lowerAscii(entry.first), "neozygisk")) {
                            valueHasNeozygisk = true;
                        }
                        if (isSuspiciousToken(entry.second) ||
                            isSuspiciousToken(entry.first)) {
                            valueHasRootToken = true;
                        }
                    }

                    if ((hasPathHide && hasMntGuard) || valueHasNeozygisk) {
                        addFinding(report, "KD-NZ-002", Severity::CRITICAL,
                                   "HIGH", "kernel_module",
                                   "NeoZygisk sysfs parameter fingerprint",
                                   "A loadable sysfs module exposes the "
                                   "NeoZygisk feature parameters even though "
                                   "the module name has been changed.",
                                   evidence.str());
                    } else if (hasPathHide || hasMntGuard ||
                               (hasHideModule && hasTargetPath)) {
                        addFinding(report, "KD-NZ-002", Severity::HIGH,
                                   "HIGH", "kernel_module",
                                   "NeoZygisk-style sysfs parameters",
                                   "A loadable sysfs module exposes one or "
                                   "more NeoZygisk feature parameter names.",
                                   evidence.str());
                    }
                    if (values.count("unicode_enable") != 0 &&
                        values.count("inode_enable") != 0) {
                        addFinding(report, "KD-GEN-005", Severity::MEDIUM,
                                   "MEDIUM", "kernel_module",
                                   "Hidden-module parameter family",
                                   "A hidden sysfs module exposes parameters "
                                   "used by a known path-hiding LKM family.",
                                   evidence.str());
                    }
                    if (valueHasRootToken) {
                        addFinding(report, "KD-GEN-006", Severity::MEDIUM,
                                   "MEDIUM", "kernel_module",
                                   "Suspicious module parameter value",
                                   "A sysfs module parameter contains a "
                                   "root-kit or root-manager token.",
                                   evidence.str());
                    }
                }
            }
        }

        if (procReadable && hiddenCandidate && !inProc) {
            std::ostringstream evidence;
            evidence << "/sys/module/" << name;
            if (!versionText.empty()) evidence << " version=" << versionText;
            if (!taintText.empty()) evidence << " taint=" << taintText;
            if (name == "soc_info" || isSuspiciousModuleName(name)) {
                addFinding(report, "KD-NZ-009", Severity::HIGH, "HIGH",
                           "kernel_module",
                           "Renamed NeoZygisk sysfs module is visible",
                           "A loadable module is missing from /proc/modules "
                           "and has no initstate attribute, while its sysfs "
                           "directory still exposes a NeoZygisk-style name.",
                           evidence.str());
            } else {
                addFinding(report, "KD-GEN-001", Severity::HIGH, "MEDIUM",
                           "kernel_module",
                           "Hidden loadable module in sysfs",
                           "A loadable sysfs module is absent from "
                           "/proc/modules and has no initstate attribute. "
                           "This is consistent with a module that changed "
                           "its state to hide from the module list.",
                           evidence.str());
            }
        }
    }

    if (procReadable) {
        std::set<std::string> procOnly;
        for (const std::string &name : report.modules.procModules) {
            if (loadableSet.count(name) == 0) procOnly.insert(name);
        }
        for (const std::string &name : procOnly) {
            report.modules.procOnlyModules.push_back(name);
        }
        if (!procOnly.empty()) {
            std::ostringstream evidence;
            evidence << "proc-only=" << joinCsv(report.modules.procOnlyModules);
            addFinding(report, "KD-GEN-004", Severity::MEDIUM, "LOW",
                       "kernel_module",
                       "proc and sysfs module views disagree",
                       "One or more modules are listed in /proc/modules but "
                       "have no loadable /sys/module directory. Hot-unload "
                       "races and parser differences can cause small "
                       "transient mismatches.",
                       evidence.str());
        }
    }

    report.modules.sysfsOutOfTreeCount = outOfTreeCount;
    report.modules.taintOutOfTree = outOfTreeCount > 0;
    std::sort(report.modules.sysfsModules.begin(),
              report.modules.sysfsModules.end());
    std::sort(report.modules.sysfsLoadableModules.begin(),
              report.modules.sysfsLoadableModules.end());
    std::sort(report.modules.sysfsOnlyModules.begin(),
              report.modules.sysfsOnlyModules.end());
    std::sort(report.modules.procOnlyModules.begin(),
              report.modules.procOnlyModules.end());

    std::ostringstream stream;
    stream << listing.names.size() << " dirs, " << loadableCount
           << " loadable, " << hiddenCount << " hidden candidates, "
           << paramModules << " parameter dirs read, " << outOfTreeCount
           << " out-of-tree, proc_view="
           << (procReadable ? "readable" : "unavailable");
    if (listing.truncated) stream << ", truncated";
    addSimpleSource(report, "kernel:sys_module", listing.status,
                    static_cast<int>(listing.names.size()), start, 0,
                    stream.str());
}

void probeProcSocInfo(Report &report) {
    Clock::time_point start = Clock::now();
    StatInfo info = statPath("/proc/soc_info");
    if (!info.exists) {
        Status status = info.error == 0 ? Status::MISSING
                                        : statusFromErrno(info.error);
        addSimpleSource(report, "kernel:proc_soc_info", status, 0, start,
                        info.error, "no /proc/soc_info directory");
        return;
    }
    if (!info.isDir) {
        addSimpleSource(report, "kernel:proc_soc_info", Status::PARSE_ERROR, 0,
                        start, 0, "/proc/soc_info is not a directory");
        return;
    }

    DirListing listing = listDir("/proc/soc_info", 64);
    if (listing.status != Status::READ_OK &&
        listing.status != Status::READ_PARTIAL) {
        addSimpleSource(report, "kernel:proc_soc_info", listing.status, 0,
                        start, listing.error,
                        "/proc/soc_info exists but cannot be listed");
        return;
    }

    report.modules.procSocInfoExists = true;
    report.modules.procSocInfoPath = "/proc/soc_info";
    report.modules.procSocInfoEntries = listing.names;
    std::sort(report.modules.procSocInfoEntries.begin(),
              report.modules.procSocInfoEntries.end());

    std::ostringstream evidence;
    evidence << "/proc/soc_info mode=" << modeString(info.mode)
             << " uid=" << info.uid << " entries="
             << joinCsv(report.modules.procSocInfoEntries);
    for (const std::string &name : listing.names) {
        StatInfo entry = statPath("/proc/soc_info/" + name);
        if (entry.exists) {
            evidence << " " << name << "=" << modeString(entry.mode)
                     << "/" << entry.uid;
        }
    }
    addKnownEntryFindings(report, report.modules.procSocInfoEntries);
    addSimpleSource(report, "kernel:proc_soc_info", listing.status,
                    static_cast<int>(listing.names.size()), start, 0,
                    evidence.str());
}

void probeProcSocTargets(Report &report) {
    Clock::time_point start = Clock::now();
    static const char *names[] = {"cpu", "cores", "chip_id", "revision"};
    std::set<std::string> entries;
    std::ostringstream evidence;
    int denied = 0;
    int missing = 0;
    for (const char *name : names) {
        StatInfo info = statPath(std::string("/proc/soc_info/") + name);
        if (info.exists) {
            entries.insert(name);
            evidence << "/proc/soc_info/" << name << "="
                     << modeString(info.mode) << "/" << info.uid << " ";
        } else if (info.error == EACCES || info.error == EPERM) {
            ++denied;
        } else {
            ++missing;
        }
    }

    if (!entries.empty()) {
        report.modules.procSocInfoExists = true;
        report.modules.procSocInfoPath = "/proc/soc_info";
        for (const std::string &entry : entries) {
            if (std::find(report.modules.procSocInfoEntries.begin(),
                          report.modules.procSocInfoEntries.end(),
                          entry) ==
                report.modules.procSocInfoEntries.end()) {
                report.modules.procSocInfoEntries.push_back(entry);
            }
        }
        std::sort(report.modules.procSocInfoEntries.begin(),
                  report.modules.procSocInfoEntries.end());
        addKnownEntryFindings(report, report.modules.procSocInfoEntries);
    }

    Status status = Status::MISSING;
    if (!entries.empty()) {
        status = Status::READ_OK;
    } else if (denied > 0) {
        status = Status::DENIED;
    }
    std::ostringstream detail;
    detail << "targeted /proc/soc_info entries: " << entries.size()
           << " visible, " << denied << " denied, " << missing << " missing";
    if (!evidence.str().empty()) detail << " " << evidence.str();
    addSimpleSource(report, "kernel:proc_soc_targets", status,
                    static_cast<int>(entries.size()), start, 0,
                    detail.str());
}

void probeProcSocVariants(Report &report) {
    Clock::time_point start = Clock::now();
    DirListing proc = listDir("/proc", 4096);
    if (proc.status != Status::READ_OK &&
        proc.status != Status::READ_PARTIAL) {
        addSimpleSource(report, "kernel:proc_scan", proc.status, 0, start,
                        proc.error, "cannot list /proc");
        return;
    }

    static const std::set<std::string> skip = {
        "self",       "thread-self", "sys",      "net",     "fs",
        "bus",        "irq",         "driver",   "acpi",    "scsi",
        "tty",        "dev",         "device-tree", "asound", "keys",
        "pressure",   "sysvipc",     "timer_list", "sched_debug",
        "interrupts", "kcore",       "kmsg",     "modules", "mounts",
        "swaps",      "uptime",      "version",  "vmstat",  "zoneinfo",
    };

    int scanned = 0;
    for (const std::string &name : proc.names) {
        if (scanned >= kMaxProcDirs) break;
        if (name.empty() || skip.count(name) != 0) continue;
        bool numeric = true;
        for (char ch : name) {
            if (ch < '0' || ch > '9') {
                numeric = false;
                break;
            }
        }
        if (numeric) continue;
        StatInfo info = statPath("/proc/" + name, false);
        if (!info.exists || !info.isDir) continue;
        ++scanned;
        DirListing entries = listDir("/proc/" + name, kMaxProcEntries);
        if (entries.status != Status::READ_OK &&
            entries.status != Status::READ_PARTIAL) {
            continue;
        }
        bool hasChip = false;
        bool hasRevision = false;
        bool hasCpu = false;
        bool hasCores = false;
        for (const std::string &entry : entries.names) {
            if (entry == "chip_id") hasChip = true;
            if (entry == "revision") hasRevision = true;
            if (entry == "cpu") hasCpu = true;
            if (entry == "cores") hasCores = true;
        }
        if ((hasChip && hasRevision) ||
            (hasChip && hasCpu && hasCores)) {
            const std::string path = "/proc/" + name;
            if (path != "/proc/soc_info") {
                int rootOnly = 0;
                for (const std::string &entry : entries.names) {
                    if (entry != "chip_id" && entry != "revision" &&
                        entry != "cpu" && entry != "cores") {
                        continue;
                    }
                    StatInfo entryInfo = statPath(path + "/" + entry);
                    if (entryInfo.exists && entryInfo.uid == 0 &&
                        (entryInfo.mode & 077) == 0) {
                        ++rootOnly;
                    }
                }
                if (rootOnly > 0) {
                    report.modules.procSocVariants.push_back(
                        path + ":" + joinCsv(entries.names));
                }
            }
        }
    }

    if (!report.modules.procSocVariants.empty()) {
        addFinding(report, "KD-GEN-007", Severity::HIGH, "MEDIUM",
                   "kernel_module",
                   "Renamed NeoZygisk proc root fingerprint",
                   "A non-standard /proc directory exposes the NeoZygisk "
                   "feature entry combination under a different name.",
                   joinCsv(report.modules.procSocVariants));
    }
    std::ostringstream stream;
    stream << scanned << " /proc directories scanned";
    addSimpleSource(report, "kernel:proc_scan", proc.status,
                    static_cast<int>(report.modules.procSocVariants.size()),
                    start, 0, stream.str());
}

void probeSysfsTargets(Report &report) {
    Clock::time_point start = Clock::now();
    static const char *modules[] = {"soc_info", "neozygisk_kernel"};
    static const char *files[] = {
        "version",
        "taint",
        "parameters/lifecycle",
        "parameters/path_hide",
        "parameters/mnt_guard",
        "parameters/target_path",
        "parameters/hide_module",
        "parameters/normalize",
        "parameters/force_b16",
        "parameters/lock_audit",
        "parameters/require_private_root",
        "parameters/track_zygote_forks",
    };

    int readable = 0;
    int denied = 0;
    int missing = 0;
    bool socInfoFound = false;
    bool neoModuleFound = false;
    std::ostringstream evidence;
    for (const char *module : modules) {
        for (const char *file : files) {
            const std::string path =
                std::string("/sys/module/") + module + "/" + file;
            ReadResult result = readFileLimited(path, 4096);
            if (result.status != Status::READ_OK &&
                result.status != Status::READ_PARTIAL) {
                if (result.status == Status::DENIED) {
                    ++denied;
                } else if (result.status == Status::MISSING) {
                    ++missing;
                }
                continue;
            }

            ++readable;
            const std::string value = trim(result.data);
            evidence << path << "=" << (value.empty() ? "<empty>" : value)
                     << " ";
            if (strcmp(module, "soc_info") == 0) socInfoFound = true;
            if (strcmp(module, "neozygisk_kernel") == 0) neoModuleFound = true;

            if (strcmp(file, "parameters/path_hide") == 0 ||
                strcmp(file, "parameters/mnt_guard") == 0) {
                addFinding(report, "KD-NZ-002", Severity::HIGH, "HIGH",
                           "kernel_module",
                           "NeoZygisk sysfs parameter is readable by path",
                           "A targeted /sys/module path exposes a NeoZygisk "
                           "feature parameter even though directory listing "
                           "is not available.",
                           evidence.str());
            }
            if (strcmp(file, "parameters/target_path") == 0 &&
                contains(lowerAscii(value), "neozygisk")) {
                addFinding(report, "KD-NZ-003", Severity::CRITICAL, "HIGH",
                           "kernel_module",
                           "NeoZygisk target path parameter is readable",
                           "The hidden module's target_path parameter still "
                           "contains the NeoZygisk data path.",
                           evidence.str());
            }
            if (strcmp(file, "version") == 0 &&
                strcmp(module, "soc_info") == 0) {
                addFinding(report, "KD-GEN-006", Severity::MEDIUM, "MEDIUM",
                           "kernel_module",
                           "soc_info sysfs module version is readable",
                           "A loadable sysfs module named soc_info exposes a "
                           "version file even when the module list is denied. "
                           "This is a strong name collision candidate, not "
                           "proof of NeoZygisk.",
                           evidence.str());
            }
            if (strcmp(file, "taint") == 0 && contains(value, "O")) {
                addFinding(report, "KD-NZ-009", Severity::HIGH, "HIGH",
                           "kernel_module",
                           "Renamed NeoZygisk sysfs module is tainted O",
                           "The soc_info sysfs directory exposes an "
                           "out-of-tree module taint flag.",
                           evidence.str());
            }
        }
    }

    if (socInfoFound) {
        if (std::find(report.modules.sysfsModules.begin(),
                      report.modules.sysfsModules.end(),
                      "soc_info") == report.modules.sysfsModules.end()) {
            report.modules.sysfsModules.push_back("soc_info");
        }
        if (std::find(report.modules.sysfsOnlyModules.begin(),
                      report.modules.sysfsOnlyModules.end(),
                      "soc_info") == report.modules.sysfsOnlyModules.end()) {
            report.modules.sysfsOnlyModules.push_back("soc_info");
        }
        if (std::find(report.modules.hiddenCandidates.begin(),
                      report.modules.hiddenCandidates.end(),
                      "soc_info") ==
            report.modules.hiddenCandidates.end()) {
            report.modules.hiddenCandidates.push_back("soc_info");
        }
    }
    if (neoModuleFound &&
        std::find(report.modules.procModules.begin(),
                  report.modules.procModules.end(),
                  "neozygisk_kernel") == report.modules.procModules.end()) {
        addFinding(report, "KD-NZ-008", Severity::HIGH, "HIGH",
                   "kernel_module",
                   "NeoZygisk module sysfs directory is readable",
                   "A targeted /sys/module/neozygisk_kernel path exists even "
                   "though the module cannot be listed normally.",
                   evidence.str());
    }

    Status status = Status::MISSING;
    if (readable > 0) {
        status = Status::READ_OK;
    } else if (denied > 0) {
        status = Status::DENIED;
    }
    std::ostringstream detail;
    detail << "targeted /sys/module probes: " << readable << " readable, "
           << denied << " denied, " << missing << " missing";
    if (!evidence.str().empty()) detail << " " << evidence.str();
    addSimpleSource(report, "kernel:sysfs_targets", status, readable, start, 0,
                    detail.str());
}

void probeSysfsControl(Report &report) {
    Clock::time_point start = Clock::now();
    ReadResult control =
        readFileLimited("/sys/module/kernel/parameters/panic", 128);
    Status status = control.status;
    std::string detail;
    if (control.status == Status::READ_OK ||
        control.status == Status::READ_PARTIAL) {
        detail = "control /sys/module/kernel/parameters/panic readable=" +
                 trim(control.data);
    } else {
        detail =
            "control /sys/module/kernel/parameters/panic unavailable; "
            "sysfs module parameter visibility is restricted for this app";
    }
    addSimpleSource(report, "kernel:sysfs_control",
                    status == Status::READ_PARTIAL ? Status::READ_OK : status,
                    status == Status::READ_OK ||
                            status == Status::READ_PARTIAL
                        ? 1
                        : 0,
                    start, control.error, detail);
}

void probeProcControl(Report &report) {
    Clock::time_point start = Clock::now();
    struct Item {
        const char *path;
        const char *label;
    };
    static const Item items[] = {
        {"/proc/version", "version"},
        {"/proc/uptime", "uptime"},
        {"/proc/self/status", "self_status"},
        {"/proc/cpuinfo", "cpuinfo"},
    };
    int visible = 0;
    int denied = 0;
    int missing = 0;
    std::ostringstream evidence;
    for (const Item &item : items) {
        StatInfo info = statPath(item.path);
        if (info.exists) {
            ++visible;
            evidence << item.path << "=" << modeString(info.mode) << "/"
                     << info.uid << " ";
        } else if (info.error == EACCES || info.error == EPERM) {
            ++denied;
        } else {
            ++missing;
        }
    }
    Status status = Status::MISSING;
    if (visible > 0) {
        status = Status::READ_OK;
    } else if (denied > 0) {
        status = Status::DENIED;
    }
    std::ostringstream detail;
    detail << "proc stat control: " << visible << " visible, " << denied
           << " denied, " << missing << " missing";
    if (!evidence.str().empty()) detail << " " << evidence.str();
    addSimpleSource(report, "kernel:proc_control", status, visible, start, 0,
                    detail.str());
}

void probeKallsyms(Report &report) {
    Clock::time_point start = Clock::now();
    ReadResult read = readFileLimited("/proc/kallsyms", kMaxKallsyms);
    if (read.status != Status::READ_OK &&
        read.status != Status::READ_PARTIAL) {
        addSimpleSource(report, "kernel:kallsyms", read.status, 0, start,
                        read.error, "cannot read /proc/kallsyms");
        return;
    }

    static const char *tokens[] = {
        "neozygisk", "nz_guard", "nz_module", "nz_path", "nz_life",
        "kpatch",    "kernelsu", "susfs",     "apatch",  "lkm_neko",
        "mnt_guard",
    };
    std::set<std::string> moduleTags;
    std::set<std::string> hits;
    int lines = 0;
    int zeroAddresses = 0;
    size_t begin = 0;
    while (begin <= read.data.size()) {
        size_t end = read.data.find('\n', begin);
        if (end == std::string::npos) end = read.data.size();
        std::string line = trim(read.data.substr(begin, end - begin));
        if (!line.empty()) {
            ++lines;
            KallsymsLine parsed;
            if (parseKallsymsLine(line, parsed)) {
                if (parsed.addressZero) ++zeroAddresses;
                if (!parsed.module.empty() &&
                    moduleTags.size() < 2048) {
                    moduleTags.insert(parsed.module);
                }
                const std::string lowerName = lowerAscii(parsed.name);
                const std::string lowerModule = lowerAscii(parsed.module);
                for (const char *token : tokens) {
                    if (contains(lowerName, token) ||
                        contains(lowerModule, token)) {
                        if (hits.size() < 64) {
                            std::string hit = parsed.name;
                            if (!parsed.module.empty()) {
                                hit += " [" + parsed.module + "]";
                            }
                            hits.insert(hit);
                        }
                        if (lowerModule == "neozygisk_kernel" ||
                            contains(lowerName, "neozygisk")) {
                            addFinding(report, "KD-NZ-011",
                                       Severity::CRITICAL, "HIGH",
                                       "kernel_module",
                                       "NeoZygisk symbols are visible in "
                                       "kallsyms",
                                       "The ordinary app can see NeoZygisk "
                                       "module symbols in /proc/kallsyms, "
                                       "even if addresses are redacted.",
                                       line);
                        } else if (lowerModule == "kernelsu" ||
                                   lowerModule == "kpatch" ||
                                   lowerModule == "susfs" ||
                                   lowerModule == "apatch") {
                            addFinding(report, "KD-ROOT-004",
                                       Severity::MEDIUM, "MEDIUM",
                                       "root_environment",
                                       "Root-manager kernel symbols visible",
                                       "kallsyms contains symbols associated "
                                       "with a root manager module.",
                                       line);
                        }
                        break;
                    }
                }
            }
        }
        if (end == read.data.size()) break;
        begin = end + 1;
    }

    report.modules.kallsymsModuleTags.assign(moduleTags.begin(),
                                             moduleTags.end());
    report.modules.kallsymsHits.assign(hits.begin(), hits.end());

    const bool procReadable = sourceReadable(report, "kernel:proc_modules");
    if (procReadable) {
        const std::set<std::string> procSet(report.modules.procModules.begin(),
                                            report.modules.procModules.end());
        std::vector<std::string> hiddenTags;
        for (const std::string &tag : moduleTags) {
            if (procSet.count(tag) == 0) hiddenTags.push_back(tag);
        }
        if (!hiddenTags.empty()) {
            addFinding(report, "KD-GEN-003", Severity::HIGH, "MEDIUM",
                       "kernel_module",
                       "kallsyms module tags are absent from /proc/modules",
                       "Module annotations in kallsyms do not appear in the "
                       "ordinary module list.",
                       joinCsv(hiddenTags));
        }
    }

    std::ostringstream stream;
    stream << lines << " lines, " << moduleTags.size() << " module tags, "
           << zeroAddresses << " zeroed addresses";
    if (!procReadable) stream << ", proc comparison skipped";
    if (read.truncated) stream << ", truncated";
    addSimpleSource(report, "kernel:kallsyms", read.status, lines, start, 0,
                    stream.str());
}

void probeTaint(Report &report) {
    Clock::time_point start = Clock::now();
    int value = -1;
    Status status = Status::ERROR;
    int error = readIntFile("/proc/sys/kernel/tainted", value, status);
    if (status == Status::READ_OK || status == Status::READ_PARTIAL) {
        report.platform.tainted = value;
        report.platform.taintFlags = decodeTaint(value);
        const bool procReadable =
            sourceReadable(report, "kernel:proc_modules");
        if ((value & 4096) != 0 && procReadable) {
            if (report.modules.procOutOfTreeCount == 0 &&
                report.modules.sysfsOutOfTreeCount == 0) {
                addFinding(report, "KD-GEN-002", Severity::HIGH, "MEDIUM",
                           "kernel_module",
                           "Out-of-tree taint without a visible module",
                           "The kernel reports the out-of-tree module taint "
                           "bit, but no visible module carries the same "
                           "origin. A hidden LKM is one possible cause.",
                           "tainted=" + std::to_string(value) +
                               " flags=" + report.platform.taintFlags);
            }
        }
    }
    std::ostringstream stream;
    if (value >= 0) {
        stream << "tainted=" << value << " flags="
               << report.platform.taintFlags;
    } else {
        stream << "unavailable";
    }
    addSimpleSource(report, "kernel:tainted", status, value >= 0 ? 1 : 0,
                    start, error, stream.str());
}

void probeCmdlineAndSelinux(Report &report) {
    Clock::time_point start = Clock::now();
    ReadResult cmdline = readFileLimited("/proc/cmdline", 64 * 1024);
    ReadResult bootconfig = readFileLimited("/proc/bootconfig", 256 * 1024);
    const std::string cmdlineText = trim(cmdline.data);
    const std::string bootconfigText = trim(bootconfig.data);

    auto valueFor = [&](const std::string &key, std::string &out) {
        if (!bootconfigText.empty() &&
            extractProperty(bootconfigText, key, out)) {
            return true;
        }
        if (!cmdlineText.empty() && extractProperty(cmdlineText, key, out)) {
            return true;
        }
        return false;
    };

    std::string value;
    report.platform.bootloaderState =
        valueFor("androidboot.verifiedbootstate", value) ? value : "unknown";
    report.platform.flashLocked =
        valueFor("androidboot.flash.locked", value) ? value : "unknown";
    report.platform.deviceState =
        valueFor("androidboot.vbmeta.device_state", value) ? value : "unknown";
    std::string selinuxBoot;
    const bool haveSelinuxBoot =
        valueFor("androidboot.selinux", selinuxBoot);

    Status cmdStatus = Status::READ_OK;
    if (cmdline.status != Status::READ_OK &&
        cmdline.status != Status::READ_PARTIAL &&
        bootconfig.status != Status::READ_OK &&
        bootconfig.status != Status::READ_PARTIAL) {
        cmdStatus = cmdline.status;
    } else if (cmdline.status == Status::READ_PARTIAL ||
               bootconfig.status == Status::READ_PARTIAL) {
        cmdStatus = Status::READ_PARTIAL;
    }
    std::ostringstream cmdDetail;
    cmdDetail << "bootloader=" << report.platform.bootloaderState
              << " flash_locked=" << report.platform.flashLocked
              << " vbmeta=" << report.platform.deviceState;
    if (haveSelinuxBoot) cmdDetail << " androidboot.selinux=" << selinuxBoot;
    addSimpleSource(report, "kernel:cmdline", cmdStatus,
                    cmdlineText.empty() && bootconfigText.empty() ? 0 : 2,
                    start, cmdline.error, cmdDetail.str());

    Clock::time_point selinuxStart = Clock::now();
    int enforce = -1;
    Status enforceStatus = Status::ERROR;
    int enforceError =
        readIntFile("/sys/fs/selinux/enforce", enforce, enforceStatus);
    if (enforceStatus == Status::READ_OK ||
        enforceStatus == Status::READ_PARTIAL) {
        report.platform.selinux = enforce == 0 ? "permissive" : "enforcing";
    } else if (haveSelinuxBoot) {
        report.platform.selinux = selinuxBoot;
    } else {
        report.platform.selinux = "unknown";
    }

    ReadResult context = readFileLimited("/proc/self/attr/current", 1024);
    if (context.status == Status::READ_OK ||
        context.status == Status::READ_PARTIAL) {
        report.platform.selinuxContext = trim(context.data);
    }
    if (report.platform.selinux == "permissive") {
        addFinding(report, "KD-BOOT-002", Severity::HIGH, "HIGH",
                   "boot_integrity",
                   "SELinux is permissive",
                   "The running kernel is not enforcing SELinux. This is a "
                   "high-risk environment signal, not proof of a specific "
                   "kernel module.",
                   "selinux=" + report.platform.selinux);
    }
    std::ostringstream selinuxDetail;
    selinuxDetail << "selinux=" << report.platform.selinux;
    if (!report.platform.selinuxContext.empty()) {
        selinuxDetail << " context=" << report.platform.selinuxContext;
    }
    addSimpleSource(report, "kernel:selinux", enforceStatus,
                    enforce >= 0 ? 1 : 0, selinuxStart, enforceError,
                    selinuxDetail.str());

    const std::string lowerCfg = lowerAscii(bootconfigText + "\n" + cmdlineText);
    static const char *tokens[] = {
        "kernelsu", "kpatch", "apatch", "susfs", "neozygisk",
        "lkm_neko", "zygisk",
    };
    for (const char *token : tokens) {
        if (contains(lowerCfg, token)) {
            addFinding(report, "KD-BOOT-003", Severity::MEDIUM, "MEDIUM",
                       "boot_integrity",
                       "Boot configuration contains a root-framework token",
                       "The boot command line or bootconfig contains a token "
                       "associated with a root manager or custom kernel.",
                       std::string("token=") + token);
            break;
        }
    }

    const std::string lowerBoot = lowerAscii(report.platform.bootloaderState);
    const std::string lowerLocked = lowerAscii(report.platform.flashLocked);
    const std::string lowerDevice = lowerAscii(report.platform.deviceState);
    if (lowerBoot == "orange" || lowerBoot == "red" ||
        lowerLocked == "0" || lowerLocked == "false" ||
        lowerDevice == "unlocked") {
        addFinding(report, "KD-BOOT-001", Severity::MEDIUM, "MEDIUM",
                   "boot_integrity",
                   "Bootloader is unlocked or verification is disabled",
                   "Boot state is inconsistent with a locked, verified stock "
                   "device. This is a context signal for an out-of-tree LKM.",
                   "verifiedbootstate=" + report.platform.bootloaderState +
                       " flash.locked=" + report.platform.flashLocked +
                       " vbmeta=" + report.platform.deviceState);
    }
}

void probeMountInfo(Report &report) {
    Clock::time_point start = Clock::now();
    ReadResult read = readFileLimited("/proc/self/mountinfo", kMaxMountInfo);
    if (read.status != Status::READ_OK &&
        read.status != Status::READ_PARTIAL) {
        addSimpleSource(report, "runtime:mountinfo", read.status, 0, start,
                        read.error, "cannot read /proc/self/mountinfo");
        return;
    }

    std::vector<MountEntry> mounts;
    std::string detail;
    if (!parseMountInfo(read.data, mounts, detail)) {
        addSimpleSource(report, "runtime:mountinfo", Status::PARSE_ERROR, 0,
                        start, 0, "no parseable mountinfo lines");
        return;
    }

    report.modules.mountCount = static_cast<int>(mounts.size());
    std::set<int> sharedIds;
    std::set<int> masterIds;
    std::vector<std::string> rootOptional;
    for (const MountEntry &entry : mounts) {
        if (entry.hasShared) {
            ++report.modules.sharedCount;
            sharedIds.insert(entry.sharedId);
        }
        if (entry.hasMaster) {
            ++report.modules.masterCount;
            masterIds.insert(entry.masterId);
        }
        if (entry.mountPoint == "/") {
            rootOptional = entry.optional;
        }

        const std::string lowerSource = lowerAscii(entry.source);
        const std::string lowerMount = lowerAscii(entry.mountPoint);
        const std::string lowerRoot = lowerAscii(entry.root);
        const std::string lowerSuper = lowerAscii(entry.superOptions);
        bool artifact = false;
        static const char *mountPrefixes[] = {
            "/data/adb/modules", "/adb/modules", "/data/adb/ksu",
            "/data/adb/magisk",  "/data/adb/ap",  "/data/adb/apatch",
            "/data/adb/susfs",
        };
        for (const char *prefix : mountPrefixes) {
            if (startsWith(lowerMount, prefix) ||
                startsWith(lowerRoot, prefix)) {
                artifact = true;
                break;
            }
        }
        if (lowerSource == "ksu" || lowerSource == "magisk" ||
            lowerSource == "apatch" || lowerSource == "kernelsu" ||
            lowerSource == "susfs" ||
            contains(lowerSource, "neozygisk")) {
            artifact = true;
        }
        if (contains(lowerSuper, "lowerdir=") &&
            (contains(lowerSuper, "/data/adb") ||
             contains(lowerSuper, "magisk") ||
             contains(lowerSuper, "ksu") ||
             contains(lowerSuper, "apatch") ||
             contains(lowerSuper, "neozygisk"))) {
            artifact = true;
        }
        if (artifact) {
            std::string line = entry.mountPoint + " <- " + entry.source +
                               " (" + entry.fsType + ")";
            if (std::find(report.modules.mountArtifacts.begin(),
                          report.modules.mountArtifacts.end(),
                          line) == report.modules.mountArtifacts.end()) {
                report.modules.mountArtifacts.push_back(line);
            }
        }
    }

    if (!rootOptional.empty()) {
        report.modules.rootPropagation = joinCsv(rootOptional);
    }
    if (!report.modules.mountArtifacts.empty()) {
        addFinding(report, "KD-MNT-003", Severity::MEDIUM, "MEDIUM",
                   "mount",
                   "Root-managed mount artifacts are visible",
                   "This app's mount namespace contains a path, source, or "
                   "overlay associated with a systemless root module.",
                   joinCsv(report.modules.mountArtifacts));
    }

    bool rootHasMaster = false;
    for (const std::string &option : rootOptional) {
        if (startsWith(option, "master:")) rootHasMaster = true;
    }
    if (report.modules.mountCount >= 40 && !rootHasMaster) {
        addFinding(report, "KD-MNT-001", Severity::LOW, "LOW",
                   "mount",
                   "Root mount propagation tag is missing",
                   "The root mount in this app's namespace has no master tag. "
                   "Some stock zygote namespaces carry master:1 on the "
                   "visible root, but OEM namespace layouts and userspace "
                   "mount cleanup can also produce a private root.",
                   "root optional=" + report.modules.rootPropagation);
    } else if (report.modules.mountCount >= 40 &&
               report.modules.masterCount <= 2) {
        addFinding(report, "KD-MNT-002", Severity::LOW, "LOW",
                   "mount",
                   "Mount propagation tree is collapsed",
                   "This namespace has many mounts but only one or two master "
                   "tags. mnt_guard-style normalization can produce this, but "
                   "OEM namespace differences are also possible.",
                   "mounts=" + std::to_string(report.modules.mountCount) +
                       " master_tags=" +
                       std::to_string(report.modules.masterCount));
    }

    int missingMaster = 0;
    for (int shared : sharedIds) {
        if (masterIds.count(shared) == 0) ++missingMaster;
    }
    if (missingMaster > 0) {
        addFinding(report, "KD-MNT-004", Severity::LOW, "LOW", "mount",
                   "Mount peer-group gap",
                   "Some shared peer group IDs have no matching master ID in "
                   "this namespace. Peer IDs are global and this can be "
                   "legitimate, so it is only a weak signal.",
                   "missing_master_ids=" + std::to_string(missingMaster));
    }

    std::ostringstream stream;
    stream << detail << ", shared=" << report.modules.sharedCount
           << " master=" << report.modules.masterCount;
    if (!report.modules.mountArtifacts.empty()) {
        stream << ", artifacts="
               << report.modules.mountArtifacts.size();
    }
    if (read.truncated) stream << ", truncated";
    addSimpleSource(report, "runtime:mountinfo", read.status,
                    static_cast<int>(mounts.size()), start, 0, stream.str());
}

void probeSelfMaps(Report &report) {
    Clock::time_point start = Clock::now();
    ReadResult read = readFileLimited("/proc/self/maps", kMaxMaps);
    if (read.status != Status::READ_OK &&
        read.status != Status::READ_PARTIAL) {
        addSimpleSource(report, "runtime:maps", read.status, 0, start,
                        read.error, "cannot read /proc/self/maps");
        return;
    }

    static const char *tokens[] = {
        "frida",     "gadget",   "libgum",  "xposed",    "lsposed",
        "riru",      "zygisk",   "neozygisk", "magisk",  "/data/adb/modules",
        "/data/adb/ksu", "/data/adb/ap", "/data/adb/susfs",
    };
    std::set<std::string> paths;
    int lines = 0;
    size_t begin = 0;
    while (begin <= read.data.size()) {
        size_t end = read.data.find('\n', begin);
        if (end == std::string::npos) end = read.data.size();
        std::string line = trim(read.data.substr(begin, end - begin));
        if (!line.empty()) {
            ++lines;
            std::vector<std::string> parts = splitWhitespace(line);
            if (parts.size() >= 6) {
                std::string path = parts[5];
                for (size_t i = 6; i < parts.size(); ++i) {
                    path += " " + parts[i];
                }
                const std::string lower = lowerAscii(path);
                bool matched = false;
                for (const char *token : tokens) {
                    if (contains(lower, token)) {
                        matched = true;
                        break;
                    }
                }
                if (matched) {
                    if (paths.size() < 64) paths.insert(path);
                    if (contains(lower, "neozygisk") ||
                        contains(lower, "/data/adb/neozygisk")) {
                        addFinding(report, "KD-NZ-007", Severity::CRITICAL,
                                   "HIGH", "runtime_integrity",
                                   "NeoZygisk path is mapped in this process",
                                   "The app's own memory map contains a "
                                   "NeoZygisk path.",
                                   path);
                    } else if (contains(lower, "frida") ||
                               contains(lower, "gadget") ||
                               contains(lower, "libgum") ||
                               contains(lower, "xposed") ||
                               contains(lower, "lsposed") ||
                               contains(lower, "riru") ||
                               contains(lower, "zygisk")) {
                        addFinding(report, "KD-RT-002", Severity::HIGH,
                                   "MEDIUM", "runtime_integrity",
                                   "Injection library path is mapped",
                                   "The app's own memory map contains a "
                                   "library or path associated with runtime "
                                   "injection.",
                                   path);
                    } else if (contains(lower, "/data/adb")) {
                        addFinding(report, "KD-RT-004", Severity::MEDIUM,
                                   "MEDIUM", "runtime_integrity",
                                   "Root-managed path is mapped",
                                   "The app's own memory map contains a path "
                                   "under /data/adb.",
                                   path);
                    }
                }
            }
        }
        if (end == read.data.size()) break;
        begin = end + 1;
    }
    report.modules.mapHits.assign(paths.begin(), paths.end());
    std::ostringstream stream;
    stream << lines << " map lines, " << paths.size() << " matched paths";
    if (read.truncated) stream << ", truncated";
    addSimpleSource(report, "runtime:maps", read.status, lines, start, 0,
                    stream.str());
}

void probeSelfFd(Report &report) {
    Clock::time_point start = Clock::now();
    DirListing listing = listDir("/proc/self/fd", 512);
    if (listing.status != Status::READ_OK &&
        listing.status != Status::READ_PARTIAL) {
        addSimpleSource(report, "runtime:fd", listing.status, 0, start,
                        listing.error, "cannot list /proc/self/fd");
        return;
    }
    std::set<std::string> hits;
    for (const std::string &fd : listing.names) {
        std::string target;
        int error = 0;
        Status status =
            readLink("/proc/self/fd/" + fd, target, error);
        if (status != Status::READ_OK && status != Status::READ_PARTIAL) {
            continue;
        }
        const std::string lower = lowerAscii(target);
        if (isSuspiciousToken(lower) || contains(lower, "/data/adb")) {
            std::string entry = fd + " -> " + target;
            if (hits.size() < 64) hits.insert(entry);
        }
        if (contains(lower, "neozygisk") ||
            contains(lower, "/data/adb/neozygisk")) {
            addFinding(report, "KD-NZ-007", Severity::CRITICAL, "HIGH",
                       "runtime_integrity",
                       "NeoZygisk path is open in this process",
                       "A file descriptor in the app points to a NeoZygisk "
                       "path.",
                       fd + " -> " + target);
        } else if (contains(lower, "zygisk") || contains(lower, "frida") ||
                   contains(lower, "gadget") || contains(lower, "xposed") ||
                   contains(lower, "lsposed") || contains(lower, "riru")) {
            addFinding(report, "KD-RT-003", Severity::HIGH, "MEDIUM",
                       "runtime_integrity",
                       "Injection path is open in this process",
                       "A file descriptor in the app points to a path "
                       "associated with runtime injection.",
                       fd + " -> " + target);
        } else if (contains(lower, "/data/adb")) {
            addFinding(report, "KD-RT-004", Severity::MEDIUM, "MEDIUM",
                       "runtime_integrity",
                       "Root-managed path is open in this process",
                       "A file descriptor in the app points under /data/adb.",
                       fd + " -> " + target);
        }
    }
    report.modules.fdhits.assign(hits.begin(), hits.end());
    std::ostringstream stream;
    stream << listing.names.size() << " fds, " << hits.size()
           << " matched targets";
    addSimpleSource(report, "runtime:fd", listing.status,
                    static_cast<int>(listing.names.size()), start, 0,
                    stream.str());
}

void probeSelfEnv(Report &report) {
    Clock::time_point start = Clock::now();
    ReadResult read = readFileLimited("/proc/self/environ", kMaxEnviron);
    std::set<std::string> hits;
    if (read.status == Status::READ_OK ||
        read.status == Status::READ_PARTIAL) {
        size_t begin = 0;
        while (begin < read.data.size()) {
            size_t end = read.data.find('\0', begin);
            if (end == std::string::npos) end = read.data.size();
            std::string entry = read.data.substr(begin, end - begin);
            if (!entry.empty()) {
                const std::string lower = lowerAscii(entry);
                if (isSuspiciousToken(lower) ||
                    (contains(lower, "/data/adb") &&
                     (contains(lower, "zygisk") ||
                      contains(lower, "modules")))) {
                    if (hits.size() < 64) hits.insert(entry);
                }
                if (contains(lower, "neozygisk")) {
                    addFinding(report, "KD-NZ-006", Severity::CRITICAL,
                               "HIGH", "runtime_integrity",
                               "NeoZygisk environment marker",
                               "The process environment contains a NeoZygisk "
                               "token.",
                               entry);
                }
            }
            if (end == read.data.size()) break;
            begin = end + 1;
        }
    }

    static const char *keys[] = {"TMP_PATH", "LD_PRELOAD", "LD_LIBRARY_PATH",
                                 "PATH"};
    for (const char *key : keys) {
        const char *value = std::getenv(key);
        if (value == nullptr || value[0] == '\0') continue;
        std::string entry = std::string(key) + "=" + value;
        const std::string lower = lowerAscii(entry);
        if (isSuspiciousToken(lower) ||
            (contains(lower, "/data/adb") &&
             (contains(lower, "zygisk") ||
              contains(lower, "modules")))) {
            if (hits.size() < 64) hits.insert(entry);
        }
        if (contains(lower, "neozygisk")) {
            addFinding(report, "KD-NZ-006", Severity::CRITICAL, "HIGH",
                       "runtime_integrity",
                       "NeoZygisk environment marker",
                       "The process environment contains a NeoZygisk token.",
                       entry);
        } else if (strcmp(key, "TMP_PATH") == 0 &&
                   contains(lower, "/data/adb") &&
                   contains(lower, "zygisk")) {
            addFinding(report, "KD-NZ-006", Severity::HIGH, "HIGH",
                       "runtime_integrity",
                       "Zygisk-style TMP_PATH environment marker",
                       "TMP_PATH points below /data/adb and contains a "
                       "Zygisk token, which is the NeoZygisk monitor "
                       "environment pattern.",
                       entry);
        } else if (strcmp(key, "LD_PRELOAD") == 0) {
            addFinding(report, "KD-RT-002", Severity::HIGH, "HIGH",
                       "runtime_integrity",
                       "LD_PRELOAD is set",
                       "The app process was started with LD_PRELOAD. On "
                       "Android this is unusual and can indicate injection.",
                       entry);
        }
    }

    report.modules.envHits.assign(hits.begin(), hits.end());
    std::ostringstream stream;
    stream << hits.size() << " suspicious environment entries";
    addSimpleSource(report, "runtime:environ", read.status,
                    static_cast<int>(hits.size()), start, read.error,
                    stream.str());
}

void probeDataPaths(Report &report) {
    struct Check {
        const char *path;
        const char *label;
        Severity severity;
        const char *rule;
        const char *domain;
    };
    static const Check checks[] = {
        {"/data/system/neozygisk", "NeoZygisk data directory",
         Severity::MEDIUM, "KD-NZ-004", "environment"},
        {"/data/adb/neozygisk", "NeoZygisk module directory",
         Severity::MEDIUM, "KD-NZ-004", "environment"},
        {"/data/adb/modules/neozygisk", "NeoZygisk module payload",
         Severity::MEDIUM, "KD-NZ-004", "environment"},
        {"/data/adb/modules/neozygisk/kernel", "NeoZygisk kernel payload",
         Severity::MEDIUM, "KD-NZ-004", "environment"},
        {"/data/local/tmp/neozygisk-debug-logs",
         "NeoZygisk debug log directory", Severity::LOW, "KD-NZ-004",
         "environment"},
        {"/proc/neozygisk_mnt_audit", "NeoZygisk mount-audit proc entry",
         Severity::HIGH, "KD-NZ-012", "kernel_module"},
        {"/sys/module/neozygisk_mnt_audit",
         "NeoZygisk mount-audit sysfs module", Severity::HIGH, "KD-NZ-012",
         "kernel_module"},
        {"/data/adb/modules", "Systemless module root", Severity::MEDIUM,
         "KD-ROOT-001", "root_environment"},
        {"/data/adb/ksu", "KernelSU data directory", Severity::MEDIUM,
         "KD-ROOT-002", "root_environment"},
        {"/data/adb/ksud", "KernelSU daemon", Severity::MEDIUM,
         "KD-ROOT-002", "root_environment"},
        {"/data/adb/magisk", "Magisk data directory", Severity::MEDIUM,
         "KD-ROOT-002", "root_environment"},
        {"/data/adb/ap", "APatch data directory", Severity::MEDIUM,
         "KD-ROOT-002", "root_environment"},
        {"/data/adb/apd", "APatch daemon", Severity::MEDIUM,
         "KD-ROOT-002", "root_environment"},
        {"/data/adb/apatch", "APatch directory", Severity::MEDIUM,
         "KD-ROOT-002", "root_environment"},
        {"/data/adb/susfs", "SUSFS directory", Severity::MEDIUM,
         "KD-ROOT-002", "root_environment"},
    };

    Clock::time_point start = Clock::now();
    int checked = 0;
    int existsCount = 0;
    int deniedCount = 0;
    for (const Check &check : checks) {
        ++checked;
        StatInfo info = statPath(check.path, true);
        if (info.exists) {
            ++existsCount;
            std::string evidence = std::string(check.path) + " exists mode=" +
                                   modeString(info.mode) + " uid=" +
                                   std::to_string(info.uid);
            report.modules.dataPathHits.push_back(evidence);
            const bool neoZygiskArtifact =
                strcmp(check.rule, "KD-NZ-004") == 0;
            std::string detail = evidence;
            if (neoZygiskArtifact) {
                detail +=
                    " (NeoZygisk userspace artifact; it does not by itself "
                    "prove that a kernel module is loaded)";
            }
            addFinding(report, check.rule, check.severity, "HIGH",
                       check.domain, check.label, detail, evidence);
        } else if (info.error == EACCES || info.error == EPERM) {
            ++deniedCount;
        }
    }

    std::ostringstream stream;
    stream << checked << " paths checked, " << existsCount << " existing, "
           << deniedCount << " denied";
    addSimpleSource(report, "fs:data_paths", Status::READ_OK,
                    existsCount, start, 0, stream.str());
}

void probeSelfStatus(Report &report) {
    Clock::time_point start = Clock::now();
    ReadResult read = readFileLimited("/proc/self/status", 128 * 1024);
    if (read.status != Status::READ_OK &&
        read.status != Status::READ_PARTIAL) {
        addSimpleSource(report, "runtime:status", read.status, 0, start,
                        read.error, "cannot read /proc/self/status");
        return;
    }

    std::map<std::string, std::string> values;
    size_t begin = 0;
    while (begin <= read.data.size()) {
        size_t end = read.data.find('\n', begin);
        if (end == std::string::npos) end = read.data.size();
        std::string line = trim(read.data.substr(begin, end - begin));
        size_t colon = line.find(':');
        if (colon != std::string::npos) {
            values[trim(line.substr(0, colon))] =
                trim(line.substr(colon + 1));
        }
        if (end == read.data.size()) break;
        begin = end + 1;
    }

    long tracerPid = 0;
    if (values.count("TracerPid") != 0) {
        parseLong(values["TracerPid"], tracerPid);
    }
    if (tracerPid != 0) {
        addFinding(report, "KD-RT-001", Severity::MEDIUM, "HIGH",
                   "runtime_integrity",
                   "A debugger or tracer is attached",
                   "/proc/self/status reports a non-zero TracerPid.",
                   "TracerPid=" + values["TracerPid"]);
    }

    unsigned long capEff = 0;
    if (values.count("CapEff") != 0) {
        parseUnsignedLong(values["CapEff"], capEff);
    }
    if ((capEff & (1UL << 21)) != 0) {
        addFinding(report, "KD-RT-006", Severity::HIGH, "HIGH",
                   "runtime_integrity",
                   "CAP_SYS_ADMIN is present in the app process",
                   "A normal third-party app must not carry CAP_SYS_ADMIN. "
                   "This suggests the process is not running with ordinary "
                   "app credentials.",
                   "CapEff=" + values["CapEff"]);
    }

    std::ostringstream stream;
    stream << "uid=" << (values.count("Uid") ? values["Uid"] : "?")
           << " seccomp=" << (values.count("Seccomp") ? values["Seccomp"] : "?")
           << " tracer=" << tracerPid
           << " capEff=" << (values.count("CapEff") ? values["CapEff"] : "?");
    addSimpleSource(report, "runtime:status", read.status,
                    static_cast<int>(values.size()), start, 0, stream.str());
}

void probeKernelPosture(Report &report) {
    Clock::time_point start = Clock::now();
    struct Item {
        const char *path;
        int *target;
    };
    Item items[] = {
        {"/proc/sys/kernel/kptr_restrict", &report.platform.kptrRestrict},
        {"/proc/sys/kernel/dmesg_restrict", &report.platform.dmesgRestrict},
        {"/proc/sys/kernel/perf_event_paranoid",
         &report.platform.perfEventParanoid},
        {"/proc/sys/kernel/unprivileged_bpf_disabled",
         &report.platform.unprivilegedBpfDisabled},
        {"/proc/sys/kernel/modules_disabled",
         &report.platform.modulesDisabled},
        {"/proc/sys/kernel/randomize_va_space",
         &report.platform.randomizeVaSpace},
    };
    int readable = 0;
    for (const Item &item : items) {
        int value = -1;
        Status status = Status::ERROR;
        readIntFile(item.path, value, status);
        if (status == Status::READ_OK || status == Status::READ_PARTIAL) {
            *item.target = value;
            ++readable;
        }
    }

    if (report.platform.kptrRestrict == 0) {
        addFinding(report, "KD-BOOT-005", Severity::LOW, "MEDIUM",
                   "kernel_posture",
                   "Kernel pointers are exposed",
                   "kptr_restrict is 0, so unprivileged readers may see "
                   "kernel symbol addresses.",
                   "kptr_restrict=0");
    }
    if (report.platform.dmesgRestrict == 0) {
        report.advisories.push_back(
            "dmesg_restrict=0: the kernel log is readable by unprivileged "
            "processes.");
    }
    if (report.platform.perfEventParanoid >= 0) {
        report.advisories.push_back(
            "perf_event_paranoid=" +
            std::to_string(report.platform.perfEventParanoid) +
            " (kernel perf attack surface).");
    }
    if (report.platform.unprivilegedBpfDisabled >= 0) {
        report.advisories.push_back(
            "unprivileged_bpf_disabled=" +
            std::to_string(report.platform.unprivilegedBpfDisabled) +
            " (unprivileged BPF policy).");
    }
    if (report.platform.modulesDisabled >= 0) {
        report.advisories.push_back(
            "modules_disabled=" +
            std::to_string(report.platform.modulesDisabled) +
            " (module loading policy).");
    }
    if (report.platform.randomizeVaSpace >= 0) {
        report.advisories.push_back(
            "randomize_va_space=" +
            std::to_string(report.platform.randomizeVaSpace) +
            " (user-space ASLR policy).");
    }

    std::ostringstream stream;
    stream << readable << "/" << (sizeof(items) / sizeof(items[0]))
           << " sysctls readable";
    addSimpleSource(report, "kernel:posture", Status::READ_OK, readable, start,
                    0, stream.str());
}

void probeTiming(Report &report) {
    Clock::time_point start = Clock::now();
    int fd = openRead("/proc/self/status");
    if (fd < 0) {
        addSimpleSource(report, "timing:vfs_getattr", statusFromErrno(errno), 0,
                        start, errno, "cannot open timing fd");
        return;
    }

    struct stat st {};
    constexpr int kIterations = 1500;
    auto measure = [](auto function, int iterations) -> double {
        double best = 1e18;
        for (int round = 0; round < 3; ++round) {
            struct timespec begin {};
            struct timespec end {};
            clock_gettime(CLOCK_MONOTONIC_RAW, &begin);
            for (int i = 0; i < iterations; ++i) function();
            clock_gettime(CLOCK_MONOTONIC_RAW, &end);
            double ns = (static_cast<double>(end.tv_sec - begin.tv_sec) *
                             1e9 +
                         static_cast<double>(end.tv_nsec - begin.tv_nsec)) /
                        static_cast<double>(iterations);
            if (ns < best) best = ns;
        }
        return best;
    };

    bool failure = false;
    auto fstatCall = [&]() {
        long result = syscall(SYS_fstat, fd, &st);
        if (result < 0) failure = true;
    };
    auto fcntlCall = [&]() {
        long result = syscall(SYS_fcntl, fd, F_GETFD, 0);
        if (result < 0) failure = true;
    };
    auto faccessCall = [&]() {
        long result = syscall(SYS_faccessat, AT_FDCWD, "/proc/self/status",
                              F_OK, 0);
        if (result < 0) failure = true;
    };

    report.timing.fstatNs = measure(fstatCall, kIterations);
    report.timing.fcntlNs = measure(fcntlCall, kIterations);
    report.timing.faccessNs = measure(faccessCall, kIterations);
    syscall(SYS_close, fd);

    if (failure) {
        addSimpleSource(report, "timing:vfs_getattr", Status::UNSUPPORTED, 0,
                        start, errno, "one or more timing syscalls failed");
        return;
    }
    if (report.timing.fcntlNs > 0.0) {
        report.timing.ratioFstatFcntl =
            report.timing.fstatNs / report.timing.fcntlNs;
    }
    if (report.timing.faccessNs > 0.0) {
        report.timing.ratioFstatFaccess =
            report.timing.fstatNs / report.timing.faccessNs;
    }
    report.timing.anomaly =
        report.timing.fstatNs >= 1500.0 &&
        report.timing.ratioFstatFcntl >= 4.0 &&
        report.timing.ratioFstatFaccess >= 3.0;

    std::ostringstream stream;
    stream << "fstat=" << report.timing.fstatNs << "ns fcntl="
           << report.timing.fcntlNs << "ns faccessat="
           << report.timing.faccessNs << "ns ratio_fcntl="
           << report.timing.ratioFstatFcntl << " ratio_faccess="
           << report.timing.ratioFstatFaccess;
    addSimpleSource(report, "timing:vfs_getattr",
                    report.timing.anomaly ? Status::READ_OK : Status::READ_OK,
                    3, start, 0, stream.str());
    if (report.timing.anomaly) {
        addFinding(report, "KD-TIME-001", Severity::LOW, "LOW",
                   "kernel_probe",
                   "fstat timing is consistent with a vfs_getattr hook",
                   "Repeated fstat calls are much slower than two control "
                   "syscalls. A kretprobe on vfs_getattr is one possible "
                   "cause; scheduler and seccomp noise can also contribute.",
                   stream.str());
    }
}

std::string baselinePath(const std::string &filesDir) {
    if (filesDir.empty()) return std::string();
    return filesDir + "/baseline.v1";
}

bool writeBaselineFile(const std::string &path, const std::string &content) {
    int fd = static_cast<int>(syscall(SYS_openat, AT_FDCWD, path.c_str(),
                                      O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
                                      0600));
    if (fd < 0) return false;
    size_t total = 0;
    while (total < content.size()) {
        ssize_t wrote = syscall(SYS_write, fd, content.data() + total,
                                content.size() - total);
        if (wrote < 0) {
            if (errno == EINTR) continue;
            syscall(SYS_close, fd);
            return false;
        }
        total += static_cast<size_t>(wrote);
    }
    syscall(SYS_close, fd);
    return true;
}

void probeBaseline(Report &report, const ScanContext &context) {
    Clock::time_point start = Clock::now();
    const std::string path = baselinePath(context.filesDir);
    if (path.empty()) {
        report.baseline.state = "UNAVAILABLE";
        addSimpleSource(report, "baseline:local", Status::UNSUPPORTED, 0, start,
                        0, "no app files directory");
        return;
    }

    std::string fingerprintSeed = report.platform.buildFingerprint;
    if (fingerprintSeed.empty()) {
        fingerprintSeed = report.platform.model + "|" +
                          report.platform.kernelRelease;
    }
    const std::string fingerprint = fnv1a64Hex(fingerprintSeed);
    std::vector<std::string> proc = report.modules.procModules;
    std::vector<std::string> sysfs = report.modules.sysfsLoadableModules;
    std::vector<std::string> soc = report.modules.procSocInfoEntries;
    std::sort(proc.begin(), proc.end());
    std::sort(sysfs.begin(), sysfs.end());
    std::sort(soc.begin(), soc.end());

    auto makeContent = [&]() {
        std::ostringstream stream;
        stream << "schema=1\n";
        stream << "fingerprint=" << fingerprint << "\n";
        stream << "kernel=" << report.platform.kernelRelease << "\n";
        stream << "taint=" << report.platform.tainted << "\n";
        stream << "proc=" << joinCsv(proc) << "\n";
        stream << "sysfs=" << joinCsv(sysfs) << "\n";
        stream << "soc=" << joinCsv(soc) << "\n";
        return stream.str();
    };

    ReadResult old = readFileLimited(path, 256 * 1024);
    if (old.status == Status::MISSING) {
        const bool wrote = writeBaselineFile(path, makeContent());
        report.baseline.state = wrote ? "FIRST_RUN" : "UNAVAILABLE";
        if (!wrote) {
            addSimpleSource(report, "baseline:local", Status::ERROR, 0, start,
                            0, "cannot create local baseline");
            return;
        }
        addFinding(report, "KD-BASE-001", Severity::INFO, "HIGH",
                   "baseline",
                   "Local baseline created",
                   "The first local snapshot was stored in app-private "
                   "storage. It is a per-install drift baseline, not a "
                   "firmware baseline.",
                   path);
        addSimpleSource(report, "baseline:local", Status::READ_OK, 0, start, 0,
                        "created local baseline");
        return;
    }
    if (old.status != Status::READ_OK &&
        old.status != Status::READ_PARTIAL) {
        report.baseline.state = "UNAVAILABLE";
        addSimpleSource(report, "baseline:local", old.status, 0, start,
                        old.error, "cannot read local baseline");
        return;
    }

    std::map<std::string, std::string> values;
    size_t begin = 0;
    while (begin <= old.data.size()) {
        size_t end = old.data.find('\n', begin);
        if (end == std::string::npos) end = old.data.size();
        std::string line = trim(old.data.substr(begin, end - begin));
        size_t equals = line.find('=');
        if (equals != std::string::npos) {
            values[line.substr(0, equals)] = line.substr(equals + 1);
        }
        if (end == old.data.size()) break;
        begin = end + 1;
    }

    const std::string oldFingerprint =
        values.count("fingerprint") ? values["fingerprint"] : std::string();
    if (oldFingerprint != fingerprint) {
        const bool wrote = writeBaselineFile(path, makeContent());
        report.baseline.state = wrote ? "RESET" : "UNAVAILABLE";
        if (!wrote) {
            addSimpleSource(report, "baseline:local", Status::ERROR, 0, start,
                            0, "cannot reset local baseline");
            return;
        }
        addFinding(report, "KD-BASE-000", Severity::INFO, "HIGH",
                   "baseline",
                   "Local baseline reset",
                   "The build fingerprint changed, so the previous local "
                   "module snapshot was replaced.",
                   "old=" + oldFingerprint + " new=" + fingerprint);
        addSimpleSource(report, "baseline:local", Status::READ_OK, 0, start, 0,
                        "baseline reset after fingerprint change");
        return;
    }

    const std::vector<std::string> oldProc =
        splitCsv(values.count("proc") ? values["proc"] : std::string());
    const std::vector<std::string> oldSoc =
        splitCsv(values.count("soc") ? values["soc"] : std::string());
    const std::set<std::string> oldProcSet(oldProc.begin(), oldProc.end());
    const std::set<std::string> currentProcSet(proc.begin(), proc.end());
    const std::set<std::string> oldSocSet(oldSoc.begin(), oldSoc.end());
    const std::set<std::string> currentSocSet(soc.begin(), soc.end());
    for (const std::string &name : currentProcSet) {
        if (oldProcSet.count(name) == 0) {
            report.baseline.addedModules.push_back(name);
        }
    }
    for (const std::string &name : oldProcSet) {
        if (currentProcSet.count(name) == 0) {
            report.baseline.removedModules.push_back(name);
        }
    }
    for (const std::string &name : currentSocSet) {
        if (oldSocSet.count(name) == 0) {
            report.baseline.addedSocEntries.push_back(name);
        }
    }
    for (const std::string &name : oldSocSet) {
        if (currentSocSet.count(name) == 0) {
            report.baseline.removedSocEntries.push_back(name);
        }
    }
    long oldTaint = 0;
    parseLong(values.count("taint") ? values["taint"] : "0", oldTaint);
    report.baseline.taintChanged =
        oldTaint != static_cast<long>(report.platform.tainted);
    const bool wrote = writeBaselineFile(path, makeContent());
    report.baseline.state = wrote ? "COMPARED" : "UNAVAILABLE";

    if (!report.baseline.addedModules.empty()) {
        addFinding(report, "KD-BASE-002", Severity::LOW, "MEDIUM",
                   "baseline",
                   "Module list changed since the local baseline",
                   "A module name appeared in /proc/modules since the previous "
                   "scan on this install. Hot-load and unload can be "
                   "legitimate.",
                   joinCsv(report.baseline.addedModules));
    }
    if (!report.baseline.removedModules.empty()) {
        addFinding(report, "KD-BASE-002", Severity::LOW, "MEDIUM",
                   "baseline",
                   "Module list changed since the local baseline",
                   "A module name disappeared from /proc/modules since the "
                   "previous scan on this install.",
                   joinCsv(report.baseline.removedModules));
    }
    if (!report.baseline.addedSocEntries.empty()) {
        addFinding(report, "KD-BASE-003", Severity::HIGH, "HIGH",
                   "baseline",
                   "NeoZygisk proc entries appeared after baseline",
                   "The local baseline did not contain these /proc/soc_info "
                   "entries, but the current scan does.",
                   joinCsv(report.baseline.addedSocEntries));
    }
    if (report.baseline.taintChanged &&
        (report.platform.tainted & 4096) != 0) {
        addFinding(report, "KD-BASE-004", Severity::MEDIUM, "MEDIUM",
                   "baseline",
                   "Kernel out-of-tree taint appeared",
                   "The out-of-tree module taint bit was not present in the "
                   "previous local snapshot.",
                   "old=" + std::to_string(oldTaint) + " new=" +
                       std::to_string(report.platform.tainted));
    }

    std::ostringstream stream;
    stream << "baseline compared, added="
           << report.baseline.addedModules.size() << " removed="
           << report.baseline.removedModules.size() << " soc_added="
           << report.baseline.addedSocEntries.size();
    addSimpleSource(report, "baseline:local",
                    wrote ? Status::READ_OK : Status::ERROR,
                    static_cast<int>(proc.size()), start, 0,
                    wrote ? stream.str() : stream.str() + ", not persisted");
}

}  // namespace

Report runProbes(const ScanContext &context) {
    Report report;
    report.engineVersion = "1.0.0";
    report.appPackage = "dev.saran.kerneldetect";
    report.appVersion = "1.0";
    report.collectedAt = iso8601UtcNow();

    probeUname(report, context);
    probeProcModules(report);
    probeSysModule(report);
    probeProcSocInfo(report);
    probeProcSocTargets(report);
    probeProcSocVariants(report);
    probeSysfsTargets(report);
    probeSysfsControl(report);
    probeProcControl(report);
    probeKallsyms(report);
    probeTaint(report);
    probeCmdlineAndSelinux(report);
    probeMountInfo(report);
    probeSelfMaps(report);
    probeSelfFd(report);
    probeSelfEnv(report);
    probeDataPaths(report);
    probeSelfStatus(report);
    probeKernelPosture(report);
    probeTiming(report);
    probeBaseline(report, context);

    report.limitations = {
        "Pure userland demo: every /proc and /sys value is provided by the "
        "kernel under test. A fully controlled kernel can filter or forge "
        "these views.",
        "No Root, no kernel memory access, no firmware baseline, no Play "
        "Integrity token and no server-side verdict are used.",
        "KPM, embedded kernel code and modified boot images cannot be "
        "enumerated from an ordinary app. This demo only detects visible "
        "artifacts and side channels.",
        "A missing or denied source is reported as unknown, never as clean.",
        "The local baseline is a per-install drift snapshot. It is not a "
        "trusted firmware baseline and must not be used as a production ban "
        "decision.",
    };
    report.advisories.push_back(
        "No permissions are requested by the APK; it runs with ordinary app "
        "UID and SELinux domain.");
    report.advisories.push_back(
        "Kernel LPE/CVE posture is intentionally out of scope for this "
        "userland demo. No exploit code or root-escalation path is included.");

    return report;
}

}  // namespace kd
