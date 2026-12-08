/* SPDX-License-Identifier: Apache-2.0 */
#include <android/log.h>
#include <jni.h>

#include <string>

#include "detector.h"
#include "json_writer.h"

namespace {

constexpr const char *kLogTag = "KernelDetect";

std::string toStdString(JNIEnv *env, jstring value) {
    if (value == nullptr) return std::string();
    const char *chars = env->GetStringUTFChars(value, nullptr);
    if (chars == nullptr) return std::string();
    std::string out(chars);
    env->ReleaseStringUTFChars(value, chars);
    return out;
}

jstring toJString(JNIEnv *env, const std::string &value) {
    jstring result = env->NewStringUTF(value.c_str());
    if (result == nullptr) {
        return env->NewStringUTF("{\"error\":\"jstring allocation failed\"}");
    }
    return result;
}

}  // namespace

extern "C" JNIEXPORT jstring JNICALL
Java_dev_saran_kerneldetect_Detector_nativeScan(
    JNIEnv *env, jclass, jstring filesDir, jint sdkInt, jstring manufacturer,
    jstring model, jstring device, jstring androidRelease, jstring fingerprint,
    jstring tags, jstring securityPatch) {
    kd::ScanContext context;
    context.filesDir = toStdString(env, filesDir);
    context.sdkInt = static_cast<int>(sdkInt);
    context.manufacturer = toStdString(env, manufacturer);
    context.model = toStdString(env, model);
    context.device = toStdString(env, device);
    context.androidRelease = toStdString(env, androidRelease);
    context.buildFingerprint = toStdString(env, fingerprint);
    context.buildTags = toStdString(env, tags);
    context.securityPatch = toStdString(env, securityPatch);

    kd::Report report = kd::runScan(context);
    __android_log_print(
        ANDROID_LOG_INFO, kLogTag,
        "scan id=%s level=%s score=%d findings=%zu duration=%ldms",
        report.scanId.c_str(), report.verdict.level.c_str(),
        report.verdict.score, report.findings.size(), report.durationMs);
    return toJString(env, kd::reportToJson(report));
}

extern "C" JNIEXPORT jstring JNICALL
Java_dev_saran_kerneldetect_Detector_nativeEngineVersion(JNIEnv *env, jclass) {
    return env->NewStringUTF("1.0.0");
}
