/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
#include "asaforge/asa_native_abi.h"
#include "frame_command_queue.hpp"

#include <cstring>
#include <dlfcn.h>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#ifdef __ANDROID__
#include <android/log.h>
#include <jni.h>
#define ASA_ALOG(prio, tag, fmt, ...) __android_log_print(prio, tag, fmt, ##__VA_ARGS__)
#else
#include <cstdio>
#define ASA_ALOG(prio, tag, fmt, ...) std::fprintf(stderr, "[%s] " fmt "\n", tag, ##__VA_ARGS__)
#endif

namespace {

struct LoadedNativeModule {
    std::string module_id;
    std::string so_name;
    std::string config_json;
    void* dl_handle = nullptr;
    const AsaNativeModuleDescriptor* desc = nullptr;
};

struct PendingLuaScript {
    std::string module_id;
    std::string script_name;
    std::string source_utf8;
};

struct BridgeRuntimeState {
    std::mutex mu;
    asaforge::FrameCommandQueue queue;
    bool host_attached = false;
    AsaLuaHostExecutor executor{};
    uint64_t frame_index = 0;
    std::unordered_map<std::string, uint64_t> command_required_caps;
    std::unordered_map<std::string, uint64_t> module_granted_caps;
    std::vector<LoadedNativeModule> native_modules;
    std::vector<PendingLuaScript> pending_lua_scripts;

#ifdef __ANDROID__
    JavaVM* jvm = nullptr;
    jclass coordinator_cls = nullptr;
    jmethodID on_cmd_result_mid = nullptr;
    jmethodID on_host_ready_mid = nullptr;
    jmethodID on_host_detached_mid = nullptr;
#endif
};

BridgeRuntimeState& state() {
    static BridgeRuntimeState s;
    return s;
}

#ifdef __ANDROID__
void notify_java_command_result(uint64_t req_id, int32_t status, const std::string& json) {
    JavaVM* vm = nullptr;
    jmethodID mid = nullptr;
    {
        std::lock_guard<std::mutex> lock(state().mu);
        vm = state().jvm;
        mid = state().on_cmd_result_mid;
        if (!vm || !state().coordinator_cls || !mid) return;
    }

    JNIEnv* env = nullptr;
    bool attached = false;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        if (vm->AttachCurrentThread(&env, nullptr) != JNI_OK || !env) return;
        attached = true;
    }

    jclass local_cls = nullptr;
    {
        std::lock_guard<std::mutex> lock(state().mu);
        if (state().coordinator_cls && state().on_cmd_result_mid) {
            local_cls = static_cast<jclass>(env->NewLocalRef(state().coordinator_cls));
            mid = state().on_cmd_result_mid;
        }
    }
    if (local_cls && mid) {
        jstring jres = env->NewStringUTF(json.c_str());
        if (jres) {
            env->CallStaticVoidMethod(local_cls, mid, static_cast<jlong>(req_id), static_cast<jint>(status), jres);
            if (env->ExceptionCheck()) env->ExceptionClear();
            env->DeleteLocalRef(jres);
        }
        env->DeleteLocalRef(local_cls);
    }
    if (attached) vm->DetachCurrentThread();
}

void notify_java_host_ready(uint32_t lua_ver, uint64_t caps) {
    JavaVM* vm = nullptr;
    jmethodID mid = nullptr;
    {
        std::lock_guard<std::mutex> lock(state().mu);
        vm = state().jvm;
        mid = state().on_host_ready_mid;
        if (!vm || !state().coordinator_cls || !mid) return;
    }

    JNIEnv* env = nullptr;
    bool attached = false;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        if (vm->AttachCurrentThread(&env, nullptr) != JNI_OK || !env) return;
        attached = true;
    }

    jclass local_cls = nullptr;
    {
        std::lock_guard<std::mutex> lock(state().mu);
        if (state().coordinator_cls && state().on_host_ready_mid) {
            local_cls = static_cast<jclass>(env->NewLocalRef(state().coordinator_cls));
            mid = state().on_host_ready_mid;
        }
    }
    if (local_cls && mid) {
        env->CallStaticVoidMethod(local_cls, mid, static_cast<jint>(2), static_cast<jint>(lua_ver), static_cast<jlong>(caps));
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->DeleteLocalRef(local_cls);
    }
    if (attached) vm->DetachCurrentThread();
}

void notify_java_host_detached() {
    JavaVM* vm = nullptr;
    jmethodID mid = nullptr;
    {
        std::lock_guard<std::mutex> lock(state().mu);
        vm = state().jvm;
        mid = state().on_host_detached_mid;
        if (!vm || !state().coordinator_cls || !mid) return;
    }

    JNIEnv* env = nullptr;
    bool attached = false;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        if (vm->AttachCurrentThread(&env, nullptr) != JNI_OK || !env) return;
        attached = true;
    }

    jclass local_cls = nullptr;
    {
        std::lock_guard<std::mutex> lock(state().mu);
        if (state().coordinator_cls && state().on_host_detached_mid) {
            local_cls = static_cast<jclass>(env->NewLocalRef(state().coordinator_cls));
            mid = state().on_host_detached_mid;
        }
    }
    if (local_cls && mid) {
        env->CallStaticVoidMethod(local_cls, mid);
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->DeleteLocalRef(local_cls);
    }
    if (attached) vm->DetachCurrentThread();
}
#endif

void dispatch_outcome(const asaforge::DrainedOutcome& out) {
    std::vector<const AsaNativeModuleDescriptor*> targets;
    {
        std::lock_guard<std::mutex> lock(state().mu);
        for (const auto& m : state().native_modules) {
            if (m.module_id == out.module_id && m.desc && m.desc->on_command_result) {
                targets.push_back(m.desc);
            }
        }
    }
    for (auto* desc : targets) {
        desc->on_command_result(out.request_id, out.status, out.result_json.c_str());
    }
#ifdef __ANDROID__
    notify_java_command_result(out.request_id, out.status, out.result_json);
#endif
}

/* Host API callbacks exposed to native modules */
int32_t host_api_get_caps(const AsaHostApi*, AsaHostCapabilities* out_caps) {
    return asa_bridge_get_capabilities(out_caps);
}

void host_api_log(const AsaHostApi*, int32_t level, const char* module_id, const char* message) {
    const char* mid = module_id ? module_id : "unknown";
    const char* msg = message ? message : "";
#ifdef __ANDROID__
    int prio = ANDROID_LOG_INFO;
    if (level == ASA_LOG_DEBUG) prio = ANDROID_LOG_DEBUG;
    else if (level == ASA_LOG_WARN) prio = ANDROID_LOG_WARN;
    else if (level >= ASA_LOG_ERROR) prio = ANDROID_LOG_ERROR;
    ASA_ALOG(prio, "AsaNativeMod", "[%s] %s", mid, msg);
#else
    (void)level;
    ASA_ALOG(0, "AsaNativeMod", "[%s] %s", mid, msg);
#endif
}

void host_api_report_error(const AsaHostApi*, const char* module_id, int32_t err_code, const char* message) {
    const char* mid = module_id ? module_id : "unknown";
    const char* msg = message ? message : "";
#ifdef __ANDROID__
    ASA_ALOG(ANDROID_LOG_ERROR, "AsaNativeMod", "[%s] ERR(%d): %s", mid, err_code, msg);
#else
    ASA_ALOG(0, "AsaNativeMod", "[%s] ERR(%d): %s", mid, err_code, msg);
#endif
}

int32_t host_api_read_config(const AsaHostApi*, const char* module_id, char* out_buf, size_t cap, size_t* out_len) {
    if (!module_id || !out_len) return ASA_ERR_INVALID_ARG;
    std::lock_guard<std::mutex> lock(state().mu);
    for (const auto& m : state().native_modules) {
        if (m.module_id == module_id) {
            *out_len = m.config_json.size();
            if (!out_buf || cap < m.config_json.size() + 1) return ASA_ERR_BUFFER_TOO_SMALL;
            std::memcpy(out_buf, m.config_json.c_str(), m.config_json.size() + 1);
            return ASA_OK;
        }
    }
    return ASA_ERR_NOT_FOUND;
}

int32_t host_api_enqueue(
    const AsaHostApi*,
    const char* module_id,
    const char* command_name,
    const char* payload_json,
    uint32_t timeout_ms,
    uint64_t* out_request_id
) {
    return asa_bridge_enqueue_command(module_id, command_name, payload_json, timeout_ms, out_request_id);
}

int32_t host_api_cancel(const AsaHostApi*, uint64_t request_id) {
    return asa_bridge_cancel_command(request_id);
}

const AsaHostApi& get_host_api_table() {
    static const AsaHostApi api{
        sizeof(AsaHostApi),
        ASA_NATIVE_ABI_VERSION,
        &host_api_get_caps,
        &host_api_log,
        &host_api_report_error,
        &host_api_read_config,
        &host_api_enqueue,
        &host_api_cancel
    };
    return api;
}

}  // namespace

extern "C" {

ASA_EXPORT int32_t asa_bridge_host_attach(const AsaLuaHostExecutor* executor) {
    if (!executor || executor->struct_size < sizeof(AsaLuaHostExecutor) ||
        executor->abi_version != ASA_NATIVE_ABI_VERSION || !executor->exec_command) {
        return ASA_ERR_INVALID_ARG;
    }

    AsaHostCapabilities caps{};
    std::vector<const AsaNativeModuleDescriptor*> modules_to_notify;
    std::vector<PendingLuaScript> scripts_to_load;

    {
        std::lock_guard<std::mutex> lock(state().mu);
        state().executor = *executor;
        state().host_attached = true;
        state().frame_index = 0;

        caps.struct_size = sizeof(AsaHostCapabilities);
        caps.abi_version = ASA_NATIVE_ABI_VERSION;
        caps.asa_api_version = 2;
        caps.lua_version_num = executor->lua_version_num;
        caps.capability_flags = executor->capability_flags | ASA_CAP_LOGGING | ASA_CAP_CONFIG | ASA_CAP_FRAME_QUEUE;
        caps.session_generation = state().queue.generation();

        for (const auto& m : state().native_modules) {
            if (m.desc && m.desc->on_host_ready) modules_to_notify.push_back(m.desc);
        }
        scripts_to_load = state().pending_lua_scripts;
    }

    // Load any queued module Lua scripts into the host's single Lua VM on attach
    if (executor->load_script) {
        for (const auto& s : scripts_to_load) {
            executor->load_script(
                executor->host_user_data,
                s.module_id.c_str(),
                s.script_name.c_str(),
                s.source_utf8.c_str()
            );
        }
    }

    for (auto* desc : modules_to_notify) {
        desc->on_host_ready(&caps);
    }

#ifdef __ANDROID__
    notify_java_host_ready(caps.lua_version_num, caps.capability_flags);
#endif
    return ASA_OK;
}

ASA_EXPORT void asa_bridge_host_detach(void) {
    std::vector<asaforge::DrainedOutcome> cancelled;
    std::vector<const AsaNativeModuleDescriptor*> modules_to_notify;

    {
        std::lock_guard<std::mutex> lock(state().mu);
        state().host_attached = false;
        state().executor = AsaLuaHostExecutor{};
        state().queue.invalidate_generation(&cancelled);
        for (const auto& m : state().native_modules) {
            if (m.desc && m.desc->on_host_detached) modules_to_notify.push_back(m.desc);
        }
    }

    for (const auto& out : cancelled) dispatch_outcome(out);
    for (auto* desc : modules_to_notify) desc->on_host_detached();

#ifdef __ANDROID__
    notify_java_host_detached();
#endif
}

ASA_EXPORT int32_t asa_bridge_register_command_cap(const char* command_name, uint64_t required_capability) {
    if (!command_name || command_name[0] == '\0') return ASA_ERR_INVALID_ARG;
    std::lock_guard<std::mutex> lock(state().mu);
    state().command_required_caps[command_name] = required_capability;
    return ASA_OK;
}

ASA_EXPORT int32_t asa_bridge_register_module_caps(const char* module_id, uint64_t granted_capabilities) {
    if (!module_id || module_id[0] == '\0') return ASA_ERR_INVALID_ARG;
    std::lock_guard<std::mutex> lock(state().mu);
    state().module_granted_caps[module_id] = granted_capabilities;
    return ASA_OK;
}

ASA_EXPORT int32_t asa_bridge_load_native_module(const char* module_id, const char* so_name, const char* config_json) {
    if (!module_id || module_id[0] == '\0' || !so_name || so_name[0] == '\0') return ASA_ERR_INVALID_ARG;
    {
        std::lock_guard<std::mutex> lock(state().mu);
        for (const auto& existing : state().native_modules) {
            if (existing.module_id == module_id && existing.so_name == so_name) {
                host_api_report_error(nullptr, module_id, ASA_ERR_INVALID_ARG, "Duplicate native module load rejected");
                return ASA_ERR_INVALID_ARG;
            }
        }
    }
    void* handle = dlopen(so_name, RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        const char* dlerr = dlerror();
        host_api_report_error(nullptr, module_id, ASA_ERR_NOT_FOUND, dlerr ? dlerr : "dlopen failed");
        return ASA_ERR_NOT_FOUND;
    }
    auto entry_fn = reinterpret_cast<AsaNativeModuleEntryFn>(dlsym(handle, "asa_native_module_entry"));
    if (!entry_fn) {
        dlclose(handle);
        host_api_report_error(nullptr, module_id, ASA_ERR_INVALID_ARG, "Missing asa_native_module_entry symbol");
        return ASA_ERR_INVALID_ARG;
    }
    const AsaNativeModuleDescriptor* desc = entry_fn();
    if (!desc || desc->struct_size < sizeof(AsaNativeModuleDescriptor) ||
        desc->abi_version != ASA_NATIVE_ABI_VERSION || !desc->on_init) {
        dlclose(handle);
        host_api_report_error(nullptr, module_id, ASA_ERR_INVALID_ARG, "Invalid AsaNativeModuleDescriptor or ABI mismatch");
        return ASA_ERR_INVALID_ARG;
    }

    const std::string cfg = config_json ? config_json : "{}";
    bool host_already_ready = false;
    AsaHostCapabilities caps{};
    {
        std::lock_guard<std::mutex> lock(state().mu);
        state().native_modules.push_back(LoadedNativeModule{module_id, so_name, cfg, handle, desc});
        host_already_ready = state().host_attached;
        if (host_already_ready) {
            caps.struct_size = sizeof(AsaHostCapabilities);
            caps.abi_version = ASA_NATIVE_ABI_VERSION;
            caps.asa_api_version = 2;
            caps.lua_version_num = state().executor.lua_version_num;
            caps.capability_flags = state().executor.capability_flags | ASA_CAP_LOGGING | ASA_CAP_CONFIG | ASA_CAP_FRAME_QUEUE;
            caps.session_generation = state().queue.generation();
        }
    }

    const int32_t rc = desc->on_init(&get_host_api_table(), module_id, cfg.c_str());
    if (rc != ASA_OK) {
        // Roll back registration and close handle so failed modules never receive ticks or leak resources
        {
            std::lock_guard<std::mutex> lock(state().mu);
            auto& mods = state().native_modules;
            for (auto it = mods.begin(); it != mods.end(); ++it) {
                if (it->dl_handle == handle && it->module_id == module_id) {
                    mods.erase(it);
                    break;
                }
            }
        }
        dlclose(handle);
        host_api_report_error(nullptr, module_id, rc, "Native module on_init returned non-zero (unloaded)");
        return rc;
    }
    if (host_already_ready && desc->on_host_ready) {
        desc->on_host_ready(&caps);
    }
    return ASA_OK;
}

ASA_EXPORT int32_t asa_bridge_load_lua_module_script(const char* module_id, const char* script_name, const char* source_utf8) {
    if (!module_id || module_id[0] == '\0' || !script_name || script_name[0] == '\0' || !source_utf8) {
        return ASA_ERR_INVALID_ARG;
    }
    AsaLuaHostExecutor exec_copy{};
    bool attached = false;
    {
        std::lock_guard<std::mutex> lock(state().mu);
        state().pending_lua_scripts.push_back(PendingLuaScript{module_id, script_name, source_utf8});
        attached = state().host_attached;
        if (attached) exec_copy = state().executor;
    }
    // Invoke load_script OUTSIDE state().mu to avoid deadlock if script calls back into bridge API
    if (attached && exec_copy.load_script) {
        return exec_copy.load_script(
            exec_copy.host_user_data,
            module_id,
            script_name,
            source_utf8
        );
    }
    return ASA_OK;
}

ASA_EXPORT int32_t asa_bridge_enqueue_command(
    const char* module_id,
    const char* command_name,
    const char* payload_json,
    uint32_t timeout_ms,
    uint64_t* out_request_id
) {
    if (!module_id || !command_name) return ASA_ERR_INVALID_ARG;
    const std::string payload = payload_json ? payload_json : "{}";
    return state().queue.enqueue(module_id, command_name, payload, timeout_ms, out_request_id);
}

ASA_EXPORT int32_t asa_bridge_cancel_command(uint64_t request_id) {
    return state().queue.cancel(request_id);
}

ASA_EXPORT uint32_t asa_bridge_drain_frame(double dt_seconds, uint32_t max_cmds) {
    AsaLuaHostExecutor exec{};
    uint64_t fidx = 0;
    std::vector<const AsaNativeModuleDescriptor*> tick_modules;
    std::unordered_map<std::string, uint64_t> cmd_caps_copy;
    std::unordered_map<std::string, uint64_t> mod_caps_copy;

    {
        std::lock_guard<std::mutex> lock(state().mu);
        if (!state().host_attached || !state().executor.exec_command) return 0;
        exec = state().executor;
        fidx = ++state().frame_index;
        cmd_caps_copy = state().command_required_caps;
        mod_caps_copy = state().module_granted_caps;
        for (const auto& m : state().native_modules) {
            if (m.desc && m.desc->on_tick) tick_modules.push_back(m.desc);
        }
    }

    // 1. Tick attached native modules on host simulation thread
    for (auto* desc : tick_modules) {
        desc->on_tick(dt_seconds, fidx);
    }

    // 2. Drain bounded batch of commands
    std::vector<asaforge::QueuedCommand> ready;
    std::vector<asaforge::DrainedOutcome> rejected;
    state().queue.pop_batch(max_cmds == 0 ? 4u : max_cmds, ready, rejected);

    for (const auto& rej : rejected) dispatch_outcome(rej);

    char res_buf[8192];
    uint32_t executed = 0;
    for (const auto& cmd : ready) {
        const int64_t start_ns = asaforge::FrameCommandQueue::monotonic_now_ns();
        const uint64_t latency_us = static_cast<uint64_t>(
            std::max<int64_t>(0, (start_ns - cmd.enqueue_ns) / 1000LL)
        );

        // Per-module capability enforcement (Revision #6!)
        auto req_it = cmd_caps_copy.find(cmd.command_name);
        if (req_it != cmd_caps_copy.end() && req_it->second != 0ULL) {
            auto mod_it = mod_caps_copy.find(cmd.module_id);
            const uint64_t granted = (mod_it != mod_caps_copy.end()) ? mod_it->second : 0ULL;
            if ((granted & req_it->second) != req_it->second) {
                state().queue.record_drained(latency_us, /*cap_denied=*/true);
                dispatch_outcome(asaforge::DrainedOutcome{
                    cmd.request_id,
                    cmd.module_id,
                    ASA_ERR_CAPABILITY_DENIED,
                    "{\"error\":\"capability_denied\"}",
                    latency_us
                });
                executed++;
                continue;
            }
        }

        size_t res_len = 0;
        res_buf[0] = '\0';
        const int32_t rc = exec.exec_command(
            exec.host_user_data,
            cmd.module_id.c_str(),
            cmd.command_name.c_str(),
            cmd.payload_json.c_str(),
            res_buf,
            sizeof(res_buf),
            &res_len
        );
        state().queue.record_drained(latency_us, false);
        const std::string res_str = (res_len > 0 && res_len < sizeof(res_buf))
            ? std::string(res_buf, res_len)
            : std::string(res_buf);

        dispatch_outcome(asaforge::DrainedOutcome{
            cmd.request_id,
            cmd.module_id,
            rc,
            res_str.empty() ? "{}" : res_str,
            latency_us
        });
        executed++;
    }
    return executed;
}

ASA_EXPORT int32_t asa_bridge_get_capabilities(AsaHostCapabilities* out_caps) {
    if (!out_caps || out_caps->struct_size < sizeof(AsaHostCapabilities)) return ASA_ERR_INVALID_ARG;
    std::lock_guard<std::mutex> lock(state().mu);
    out_caps->abi_version = ASA_NATIVE_ABI_VERSION;
    out_caps->asa_api_version = 2;
    out_caps->lua_version_num = state().host_attached ? state().executor.lua_version_num : 0;
    out_caps->capability_flags = state().host_attached
        ? (state().executor.capability_flags | ASA_CAP_LOGGING | ASA_CAP_CONFIG | ASA_CAP_FRAME_QUEUE)
        : (ASA_CAP_LOGGING | ASA_CAP_CONFIG);
    out_caps->session_generation = state().queue.generation();
    return ASA_OK;
}

ASA_EXPORT int32_t asa_bridge_get_queue_stats(AsaQueueBenchmarkStats* out_stats) {
    if (!out_stats || out_stats->struct_size < sizeof(AsaQueueBenchmarkStats)) return ASA_ERR_INVALID_ARG;
    uint64_t mod_count = 0;
    {
        std::lock_guard<std::mutex> lock(state().mu);
        mod_count = state().native_modules.size();
    }
    state().queue.fill_stats(out_stats, mod_count);
    return ASA_OK;
}

ASA_EXPORT void asa_bridge_shutdown_all(void) {
    std::vector<LoadedNativeModule> to_close;
    {
        std::lock_guard<std::mutex> lock(state().mu);
        to_close.swap(state().native_modules);
        state().pending_lua_scripts.clear();
        state().queue.invalidate_generation(nullptr);
    }
    for (auto& m : to_close) {
        if (m.desc && m.desc->on_shutdown) m.desc->on_shutdown();
        if (m.dl_handle) dlclose(m.dl_handle);
    }
}

#ifdef __ANDROID__
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    if (!vm) return JNI_ERR;
    std::lock_guard<std::mutex> lock(state().mu);
    state().jvm = vm;
    return JNI_VERSION_1_6;
}

JNIEXPORT void JNICALL
Java_com_asaforge_bridge_runtime_AsaNativeBridge_nativeBindCoordinator(JNIEnv* env, jclass, jclass coordCls) {
    if (!env || !coordCls) return;
    jmethodID cmd_mid = env->GetStaticMethodID(coordCls, "onNativeCommandResult", "(JILjava/lang/String;)V");
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        ASA_ALOG(ANDROID_LOG_ERROR, "AsaBridge_Native", "Missing AsaRuntimeCoordinator.onNativeCommandResult");
        cmd_mid = nullptr;
    }
    jmethodID ready_mid = env->GetStaticMethodID(coordCls, "onNativeHostReady", "(IIJ)V");
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        ASA_ALOG(ANDROID_LOG_ERROR, "AsaBridge_Native", "Missing AsaRuntimeCoordinator.onNativeHostReady");
        ready_mid = nullptr;
    }
    jmethodID detach_mid = env->GetStaticMethodID(coordCls, "onNativeHostDetached", "()V");
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        ASA_ALOG(ANDROID_LOG_ERROR, "AsaBridge_Native", "Missing AsaRuntimeCoordinator.onNativeHostDetached");
        detach_mid = nullptr;
    }
    jclass global_ref = static_cast<jclass>(env->NewGlobalRef(coordCls));
    if (!global_ref) {
        ASA_ALOG(ANDROID_LOG_ERROR, "AsaBridge_Native", "NewGlobalRef failed for coordinator class");
        return;
    }
    std::lock_guard<std::mutex> lock(state().mu);
    if (state().coordinator_cls) env->DeleteGlobalRef(state().coordinator_cls);
    state().coordinator_cls = global_ref;
    state().on_cmd_result_mid = cmd_mid;
    state().on_host_ready_mid = ready_mid;
    state().on_host_detached_mid = detach_mid;
}

JNIEXPORT jint JNICALL
Java_com_asaforge_bridge_runtime_AsaNativeBridge_nativeRegisterModuleCaps(JNIEnv* env, jclass, jstring jMod, jlong caps) {
    if (!env || !jMod) return ASA_ERR_INVALID_ARG;
    const char* mod = env->GetStringUTFChars(jMod, nullptr);
    if (!mod) return ASA_ERR_INVALID_ARG;
    int32_t rc = asa_bridge_register_module_caps(mod, static_cast<uint64_t>(caps));
    env->ReleaseStringUTFChars(jMod, mod);
    return rc;
}

JNIEXPORT jint JNICALL
Java_com_asaforge_bridge_runtime_AsaNativeBridge_nativeLoadModuleSo(JNIEnv* env, jclass, jstring jMod, jstring jSo, jstring jCfg) {
    if (!env || !jMod || !jSo) return ASA_ERR_INVALID_ARG;
    const char* mod = env->GetStringUTFChars(jMod, nullptr);
    if (!mod) return ASA_ERR_INVALID_ARG;
    const char* so = env->GetStringUTFChars(jSo, nullptr);
    if (!so) {
        env->ReleaseStringUTFChars(jMod, mod);
        return ASA_ERR_INVALID_ARG;
    }
    const char* cfg = jCfg ? env->GetStringUTFChars(jCfg, nullptr) : "{}";
    if (!cfg) {
        env->ReleaseStringUTFChars(jMod, mod);
        env->ReleaseStringUTFChars(jSo, so);
        return ASA_ERR_INVALID_ARG;
    }
    int32_t rc = asa_bridge_load_native_module(mod, so, cfg);
    env->ReleaseStringUTFChars(jMod, mod);
    env->ReleaseStringUTFChars(jSo, so);
    if (jCfg) env->ReleaseStringUTFChars(jCfg, cfg);
    return rc;
}

JNIEXPORT jint JNICALL
Java_com_asaforge_bridge_runtime_AsaNativeBridge_nativeLoadLuaScript(JNIEnv* env, jclass, jstring jMod, jstring jName, jstring jSrc) {
    if (!env || !jMod || !jName || !jSrc) return ASA_ERR_INVALID_ARG;
    const char* mod = env->GetStringUTFChars(jMod, nullptr);
    if (!mod) return ASA_ERR_INVALID_ARG;
    const char* name = env->GetStringUTFChars(jName, nullptr);
    if (!name) {
        env->ReleaseStringUTFChars(jMod, mod);
        return ASA_ERR_INVALID_ARG;
    }
    const char* src = env->GetStringUTFChars(jSrc, nullptr);
    if (!src) {
        env->ReleaseStringUTFChars(jMod, mod);
        env->ReleaseStringUTFChars(jName, name);
        return ASA_ERR_INVALID_ARG;
    }
    int32_t rc = asa_bridge_load_lua_module_script(mod, name, src);
    env->ReleaseStringUTFChars(jMod, mod);
    env->ReleaseStringUTFChars(jName, name);
    env->ReleaseStringUTFChars(jSrc, src);
    return rc;
}

JNIEXPORT jlong JNICALL
Java_com_asaforge_bridge_runtime_AsaNativeBridge_nativeEnqueueCommand(JNIEnv* env, jclass, jstring jMod, jstring jCmd, jstring jPayload, jint timeoutMs) {
    if (!env || !jMod || !jCmd) return static_cast<jlong>(ASA_ERR_INVALID_ARG);
    const char* mod = env->GetStringUTFChars(jMod, nullptr);
    if (!mod) return static_cast<jlong>(ASA_ERR_INVALID_ARG);
    const char* cmd = env->GetStringUTFChars(jCmd, nullptr);
    if (!cmd) {
        env->ReleaseStringUTFChars(jMod, mod);
        return static_cast<jlong>(ASA_ERR_INVALID_ARG);
    }
    const char* payload = jPayload ? env->GetStringUTFChars(jPayload, nullptr) : "{}";
    if (!payload) {
        env->ReleaseStringUTFChars(jMod, mod);
        env->ReleaseStringUTFChars(jCmd, cmd);
        return static_cast<jlong>(ASA_ERR_INVALID_ARG);
    }
    uint64_t req_id = 0;
    int32_t rc = asa_bridge_enqueue_command(mod, cmd, payload, static_cast<uint32_t>(timeoutMs), &req_id);
    env->ReleaseStringUTFChars(jMod, mod);
    env->ReleaseStringUTFChars(jCmd, cmd);
    if (jPayload) env->ReleaseStringUTFChars(jPayload, payload);
    return (rc == ASA_OK) ? static_cast<jlong>(req_id) : static_cast<jlong>(rc);
}

JNIEXPORT jboolean JNICALL
Java_com_asaforge_bridge_runtime_AsaNativeBridge_nativeCancelCommand(JNIEnv*, jclass, jlong reqId) {
    return asa_bridge_cancel_command(static_cast<uint64_t>(reqId)) == ASA_OK ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jlong JNICALL
Java_com_asaforge_bridge_runtime_AsaNativeBridge_nativeGetCapabilities(JNIEnv*, jclass) {
    AsaHostCapabilities caps{};
    caps.struct_size = sizeof(caps);
    if (asa_bridge_get_capabilities(&caps) != ASA_OK) return 0L;
    return static_cast<jlong>(caps.capability_flags);
}

JNIEXPORT jstring JNICALL
Java_com_asaforge_bridge_runtime_AsaNativeBridge_nativeGetStatsJson(JNIEnv* env, jclass) {
    AsaQueueBenchmarkStats st{};
    st.struct_size = sizeof(st);
    asa_bridge_get_queue_stats(&st);
    char buf[512];
    std::snprintf(
        buf, sizeof(buf),
        "{\"pending\":%u,\"enqueued\":%llu,\"drained\":%llu,\"droppedFull\":%llu,"
        "\"timedOut\":%llu,\"cancelled\":%llu,\"capDenied\":%llu,"
        "\"p50Us\":%llu,\"p95Us\":%llu,\"maxUs\":%llu,\"nativeModules\":%llu}",
        st.pending_count,
        static_cast<unsigned long long>(st.total_enqueued),
        static_cast<unsigned long long>(st.total_drained),
        static_cast<unsigned long long>(st.total_dropped_full),
        static_cast<unsigned long long>(st.total_timed_out),
        static_cast<unsigned long long>(st.total_cancelled),
        static_cast<unsigned long long>(st.total_cap_denied),
        static_cast<unsigned long long>(st.latency_p50_us),
        static_cast<unsigned long long>(st.latency_p95_us),
        static_cast<unsigned long long>(st.latency_max_us),
        static_cast<unsigned long long>(st.active_native_modules)
    );
    return env->NewStringUTF(buf);
}

JNIEXPORT void JNICALL
Java_com_asaforge_bridge_runtime_AsaNativeBridge_nativeShutdownAll(JNIEnv*, jclass) {
    asa_bridge_shutdown_all();
}
#endif

}  // extern "C"
