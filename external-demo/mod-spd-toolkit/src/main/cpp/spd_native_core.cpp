/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
#include <jni.h>
#include <android/log.h>
#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdint>

namespace {
constexpr const char* kLogTag = "AsaSpdNative";
std::atomic<int64_t> g_native_ops{0};
}  // namespace

extern "C" {

JNIEXPORT jstring JNICALL
Java_org_karisyono_mod_spd_SpdNativeCore_nativeGetEngineBanner(JNIEnv* env, jclass) {
    return env->NewStringUTF("SPD Native Core C++17 v1.1.0 (ARM64 16KB)");
}

JNIEXPORT jint JNICALL
Java_org_karisyono_mod_spd_SpdNativeCore_nativeComputeCombatIndex(
    JNIEnv*,
    jclass,
    jint hp,
    jint ht,
    jint strength,
    jint depth,
    jint gold
) {
    g_native_ops.fetch_add(1, std::memory_order_relaxed);
    const double safe_ht = std::max(1, static_cast<int>(ht));
    const double hp_ratio = std::clamp(static_cast<double>(hp) / safe_ht, 0.0, 1.0);
    const double expected_str = 10.0 + std::floor(std::max(0, static_cast<int>(depth) - 1) / 5.0) * 2.0;
    const double str_ratio = std::clamp(static_cast<double>(strength) / std::max(10.0, expected_str), 0.5, 1.5);
    const double gold_bonus = std::min(10.0, std::log10(std::max(1, static_cast<int>(gold)) + 1.0) * 3.0);

    const double raw_score = (hp_ratio * 55.0) + ((str_ratio / 1.5) * 35.0) + gold_bonus;
    return static_cast<jint>(std::clamp(static_cast<int>(std::lround(raw_score)), 0, 100));
}

JNIEXPORT jfloat JNICALL
Java_org_karisyono_mod_spd_SpdNativeCore_nativeClampTimeScale(
    JNIEnv*,
    jclass,
    jfloat requested
) {
    g_native_ops.fetch_add(1, std::memory_order_relaxed);
    if (!std::isfinite(requested)) return 1.0f;
    return std::clamp(requested, 0.5f, 3.0f);
}

JNIEXPORT jlong JNICALL
Java_org_karisyono_mod_spd_SpdNativeCore_nativeRecordAction(
    JNIEnv*,
    jclass,
    jint actionCode
) {
    const int64_t total = g_native_ops.fetch_add(1, std::memory_order_relaxed) + 1;
    __android_log_print(ANDROID_LOG_DEBUG, kLogTag, "nativeRecordAction code=%d total=%lld",
                        static_cast<int>(actionCode), static_cast<long long>(total));
    return static_cast<jlong>(total);
}

JNIEXPORT jlong JNICALL
Java_org_karisyono_mod_spd_SpdNativeCore_nativeGetOpCount(JNIEnv*, jclass) {
    return static_cast<jlong>(g_native_ops.load(std::memory_order_relaxed));
}

}  // extern "C"
