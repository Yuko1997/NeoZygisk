#include <iostream>
#include <string>
#include <vector>

#include "json_writer.h"
#include "model.h"
#include "parsers.h"
#include "rules.h"

namespace {

int failures = 0;

void check(bool condition, const std::string &message) {
    if (!condition) {
        ++failures;
        std::cerr << "FAIL: " << message << "\n";
    }
}

void readableSources(kd::Report &report) {
    for (const char *id : {"kernel:proc_modules", "kernel:sys_module",
                           "runtime:mountinfo", "kernel:kallsyms"}) {
        kd::SourceReport source;
        source.id = id;
        source.status = kd::Status::READ_OK;
        kd::addSource(report, source);
    }
    kd::SourceReport soc;
    soc.id = "kernel:proc_soc_targets";
    soc.status = kd::Status::MISSING;
    kd::addSource(report, soc);
}

}  // namespace

int main() {
    {
        std::string text =
            "neozygisk_kernel 401408 1 - Live 0x0000000000000000 (O)\n"
            "camera 5582848 43 camera_extension, Live 0x0000000000000000 (O)\n"
            "bad line\n";
        std::vector<kd::ProcModule> modules;
        std::string detail;
        check(kd::parseProcModules(text, modules, detail),
              "parseProcModules returns true");
        check(modules.size() == 2, "parseProcModules skips malformed line");
        check(modules[0].name == "camera", "parseProcModules sorts names");
        check(modules[1].outOfTree, "parseProcModules reads taint O");
    }

    {
        std::string text =
            "10 1 0:1 / / rw,relatime master:1 - tmpfs tmpfs rw\n"
            "11 10 0:2 / /dev rw,relatime shared:9 - tmpfs tmpfs rw\n";
        std::vector<kd::MountEntry> mounts;
        std::string detail;
        check(kd::parseMountInfo(text, mounts, detail),
              "parseMountInfo returns true");
        check(mounts.size() == 2, "parseMountInfo parses two rows");
        check(mounts[0].hasMaster && mounts[0].masterId == 1,
              "parseMountInfo reads master:1");
        check(mounts[1].hasShared && mounts[1].sharedId == 9,
              "parseMountInfo reads shared:9");
    }

    {
        kd::KallsymsLine line;
        check(kd::parseKallsymsLine(
                  "0000000000000000 t nz_guard_copy_mnt_ns [neozygisk_kernel]",
                  line),
              "parseKallsymsLine parses a module line");
        check(line.name == "nz_guard_copy_mnt_ns",
              "parseKallsymsLine reads symbol");
        check(line.module == "neozygisk_kernel",
              "parseKallsymsLine reads module tag");
        check(line.addressZero, "parseKallsymsLine detects redacted address");
    }

    {
        check(kd::jsonEscape("a\"b\\c\n") == "a\\\"b\\\\c\\n",
              "jsonEscape escapes quotes, slash and newline");
    }

    {
        kd::Report report;
        readableSources(report);
        kd::evaluate(report);
        check(report.verdict.level == "R0_NORMAL",
              "clean readable report is R0_NORMAL");
    }

    {
        kd::Report report;
        readableSources(report);
        kd::addFinding(report, "KD-NZ-002", kd::Severity::CRITICAL, "HIGH",
                       "kernel_module", "test", "test");
        kd::evaluate(report);
        check(report.verdict.level == "R4_CRITICAL",
              "critical direct fingerprint is R4_CRITICAL");
    }

    {
        kd::Report report;
        kd::SourceReport denied;
        denied.id = "kernel:proc_modules";
        denied.status = kd::Status::DENIED;
        kd::addSource(report, denied);
        kd::SourceReport sysfs;
        sysfs.id = "kernel:sys_module";
        sysfs.status = kd::Status::DENIED;
        kd::addSource(report, sysfs);
        kd::evaluate(report);
        check(report.verdict.level == "R_UNKNOWN",
              "denied critical sources are R_UNKNOWN");
    }

    {
        kd::Report report;
        kd::SourceReport mount;
        mount.id = "runtime:mountinfo";
        mount.status = kd::Status::READ_OK;
        kd::addSource(report, mount);
        kd::SourceReport soc;
        soc.id = "kernel:proc_soc_targets";
        soc.status = kd::Status::MISSING;
        kd::addSource(report, soc);
        kd::evaluate(report);
        check(report.verdict.coverage == "MEDIUM",
              "primary target plus mountinfo gives MEDIUM coverage");
        check(report.verdict.level == "R_UNKNOWN",
              "MEDIUM coverage without findings is R_UNKNOWN");
    }

    {
        kd::Report report;
        readableSources(report);
        report.modules.hiddenCandidates.push_back("random_hidden_module");
        kd::evaluate(report);
        check(report.verdict.level == "R3_HIGH",
              "hidden loadable module candidate is R3_HIGH");
    }

    {
        kd::Report report;
        report.engineVersion = "1.0.0";
        report.scanId = "test";
        report.collectedAt = "2026-12-08T00:00:00Z";
        std::string json = kd::reportToJson(report);
        check(json.find("\"schemaVersion\":1") != std::string::npos,
              "reportToJson includes schema version");
        check(json.find("\"findings\":[") != std::string::npos,
              "reportToJson includes findings array");
    }

    if (failures == 0) {
        std::cout << "all host parser/rule tests passed\n";
        return 0;
    }
    std::cerr << failures << " host test(s) failed\n";
    return 1;
}
