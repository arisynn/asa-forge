/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
#include "asaforge/asa_native_abi.h"
#include "asaforge/asa_lua_host_helper.hpp"

#include <GLES2/gl2.h>
#include <android/log.h>
#include <dlfcn.h>
#include <jni.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "AsaSandboxLua", __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "AsaSandboxLua", __VA_ARGS__)

namespace {

using HostAttachFn = int32_t (*)(const AsaLuaHostExecutor*);
using HostDetachFn = void (*)();
using RegCmdCapFn = int32_t (*)(const char*, uint64_t);
using DrainFrameFn = uint32_t (*)(double, uint32_t);
using GetStatsFn = int32_t (*)(AsaQueueBenchmarkStats*);

struct NativeHostState {
    std::unique_ptr<asaforge::HostOwnedLuaVm> vm;
    void* bridge_handle = nullptr;
    HostAttachFn fn_attach = nullptr;
    HostDetachFn fn_detach = nullptr;
    RegCmdCapFn fn_reg_cmd_cap = nullptr;
    DrainFrameFn fn_drain = nullptr;
    GetStatsFn fn_stats = nullptr;
    bool bridge_attached = false;

    double sim_speed = 1.0;
    double anim_phase = 0.0;
    int64_t last_frame_ns = 0;

    std::mutex hud_mu;
    std::string cached_hud = "Initializing Lua 5.4.7 VM...";
    std::array<double, 120> frame_ms_ring{};
    size_t frame_ms_cursor = 0;
    size_t frame_ms_count = 0;
};

NativeHostState& host() {
    static NativeHostState h;
    return h;
}

int64_t now_ns() {
    using namespace std::chrono;
    return duration_cast<nanoseconds>(steady_clock::now().time_since_epoch()).count();
}

int32_t host_exec_lua_command(
    void* ud,
    const char* module_id,
    const char* command_name,
    const char* payload_json,
    char* out_buf,
    size_t out_cap,
    size_t* out_len
) {
    auto* vm = static_cast<asaforge::HostOwnedLuaVm*>(ud);
    if (!vm) return ASA_ERR_NOT_READY;
    std::string res;
    int32_t rc = vm->invoke_dispatcher("asa_dispatch", module_id, command_name, payload_json, res);
    if (rc == ASA_OK && command_name && std::strcmp(command_name, "sim.set_speed") == 0) {
        lua_State* L = vm->raw();
        if (L) {
            int top = lua_gettop(L);
            lua_getglobal(L, "SIM");
            if (lua_istable(L, -1)) {
                lua_getfield(L, -1, "sim_speed");
                if (lua_isnumber(L, -1)) host().sim_speed = lua_tonumber(L, -1);
            }
            lua_settop(L, top);
        }
    }
    const size_t n = std::min(res.size(), out_cap > 0 ? out_cap - 1 : 0);
    if (out_buf && out_cap > 0) {
        std::memcpy(out_buf, res.data(), n);
        out_buf[n] = '\0';
    }
    if (out_len) *out_len = n;
    return rc;
}

int32_t host_load_lua_script(
    void* ud,
    const char* module_id,
    const char* script_name,
    const char* source_utf8
) {
    auto* vm = static_cast<asaforge::HostOwnedLuaVm*>(ud);
    if (!vm) return ASA_ERR_NOT_READY;
    std::string err;
    std::string chunk = std::string("@") + (module_id ? module_id : "mod") + "/" + (script_name ? script_name : "script.lua");
    int32_t rc = vm->load_and_run_chunk(chunk.c_str(), source_utf8, &err);
    if (rc != ASA_OK) {
        LOGE("Module Lua load error (%s): %s", chunk.c_str(), err.c_str());
    } else {
        LOGI("Module Lua loaded cleanly into single-owner VM: %s", chunk.c_str());
    }
    return rc;
}

void try_attach_asa_bridge() {
    auto& h = host();
    if (h.bridge_attached || !h.vm) return;

    if (!h.bridge_handle) {
        h.bridge_handle = dlopen("libasa_bridge_native.so", RTLD_NOW | RTLD_LOCAL);
    }
    if (!h.bridge_handle) {
        LOGI("Running as unpatched standalone Lua 5.4 sandbox (libasa_bridge_native.so not present).");
        return;
    }

    h.fn_attach = reinterpret_cast<HostAttachFn>(dlsym(h.bridge_handle, "asa_bridge_host_attach"));
    h.fn_detach = reinterpret_cast<HostDetachFn>(dlsym(h.bridge_handle, "asa_bridge_host_detach"));
    h.fn_reg_cmd_cap = reinterpret_cast<RegCmdCapFn>(dlsym(h.bridge_handle, "asa_bridge_register_command_cap"));
    h.fn_drain = reinterpret_cast<DrainFrameFn>(dlsym(h.bridge_handle, "asa_bridge_drain_frame"));
    h.fn_stats = reinterpret_cast<GetStatsFn>(dlsym(h.bridge_handle, "asa_bridge_get_queue_stats"));

    if (!h.fn_attach || !h.fn_drain) return;

    if (h.fn_reg_cmd_cap) {
        h.fn_reg_cmd_cap("sim.spawn_item", ASA_CAP_ITEM_SPAWN);
        h.fn_reg_cmd_cap("sim.inventory_tx", ASA_CAP_INVENTORY_TX);
        h.fn_reg_cmd_cap("sim.set_stat", ASA_CAP_PLAYER_STATS);
        h.fn_reg_cmd_cap("sim.craft_item", ASA_CAP_CRAFTING);
        h.fn_reg_cmd_cap("sim.set_speed", ASA_CAP_SIM_SPEED);
        h.fn_reg_cmd_cap("sim.get_state", ASA_CAP_LUA_54);
    }

    AsaLuaHostExecutor exec{};
    exec.struct_size = sizeof(exec);
    exec.abi_version = ASA_NATIVE_ABI_VERSION;
    exec.lua_version_num = 504;
    exec.capability_flags =
        ASA_CAP_LOGGING | ASA_CAP_CONFIG | ASA_CAP_TICK | ASA_CAP_LUA_54 |
        ASA_CAP_FRAME_QUEUE | ASA_CAP_OVERLAY_UI | ASA_CAP_ASSETS |
        ASA_CAP_ITEM_SPAWN | ASA_CAP_INVENTORY_TX | ASA_CAP_PLAYER_STATS |
        ASA_CAP_CRAFTING | ASA_CAP_SIM_SPEED;
    exec.host_user_data = h.vm.get();
    exec.exec_command = &host_exec_lua_command;
    exec.load_script = &host_load_lua_script;

    if (h.fn_attach(&exec) == ASA_OK) {
        h.bridge_attached = true;
        LOGI("Attached single-owner Lua 5.4.7 host to libasa_bridge_native.so cleanly!");
    }
}

}  // namespace

extern "C" {

JNIEXPORT jboolean JNICALL
Java_com_asaforge_sandbox_lua_SandboxLuaActivity_nativeInitGlHost(JNIEnv* env, jobject, jstring jWorldSimLua) {
    auto& h = host();
    const char* src = env->GetStringUTFChars(jWorldSimLua, nullptr);

    // Always recreate VM cleanly on GL surface init on the GL thread
    if (h.bridge_attached && h.fn_detach) {
        h.fn_detach();
        h.bridge_attached = false;
    }
    h.vm = std::make_unique<asaforge::HostOwnedLuaVm>(4u * 1024u * 1024u);
    std::string err;
    int32_t rc = h.vm->load_and_run_chunk("@sim/world_sim.lua", src, &err);
    env->ReleaseStringUTFChars(jWorldSimLua, src);
    if (rc != ASA_OK) {
        LOGE("Failed to load world_sim.lua: %s", err.c_str());
        return JNI_FALSE;
    }

    h.last_frame_ns = now_ns();
    h.sim_speed = 1.0;
    try_attach_asa_bridge();
    return JNI_TRUE;
}

JNIEXPORT void JNICALL
Java_com_asaforge_sandbox_lua_SandboxLuaActivity_nativeRenderFrame(JNIEnv*, jobject) {
    auto& h = host();
    const int64_t t_start = now_ns();
    double dt = (h.last_frame_ns > 0) ? ((t_start - h.last_frame_ns) / 1e9) : 0.016;
    if (dt < 0.001 || dt > 0.1) dt = 0.016;
    h.last_frame_ns = t_start;

    // 1. Drain bounded command queue & tick native modules on GL thread
    if (h.bridge_attached && h.fn_drain) {
        h.fn_drain(dt, 8);
    }

    // 2. Step host-owned Lua 5.4 simulation on GL thread
    if (h.vm && h.vm->raw()) {
        lua_State* L = h.vm->raw();
        int top = lua_gettop(L);
        lua_getglobal(L, "sim_step");
        if (lua_isfunction(L, -1)) {
            lua_pushnumber(L, dt);
            if (lua_pcall(L, 1, 0, 0) != LUA_OK) {
                lua_pop(L, 1);
            }
        }
        lua_settop(L, top);
    }

    // 3. Render sleek animated Obsidian + pulsing Electric Violet GLES 2.0 backdrop responsive to sim_speed!
    h.anim_phase += dt * h.sim_speed * 1.6;
    const float pulse = 0.5f + 0.5f * static_cast<float>(std::sin(h.anim_phase));
    const float r = (h.bridge_attached ? 0.04f : 0.025f) + 0.045f * pulse;
    const float g = (h.bridge_attached ? 0.08f : 0.020f) + 0.030f * pulse;
    const float b = (h.bridge_attached ? 0.12f : 0.065f) + 0.110f * pulse;
    glClearColor(r, g, b, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);

    // 4. Record frame timing & refresh HUD snapshot ~4x/sec
    const double frame_ms = (now_ns() - t_start) / 1e6;
    h.frame_ms_ring[h.frame_ms_cursor] = frame_ms;
    h.frame_ms_cursor = (h.frame_ms_cursor + 1) % h.frame_ms_ring.size();
    if (h.frame_ms_count < h.frame_ms_ring.size()) h.frame_ms_count++;

    static int hud_div = 0;
    if ((++hud_div % 15) == 0 && h.vm && h.vm->raw()) {
        std::string sim_text;
        h.vm->invoke_dispatcher("sim_summary_text", "", "", "", sim_text);

        double p50 = 0.0, p95 = 0.0;
        if (h.frame_ms_count > 0) {
            std::vector<double> sorted(h.frame_ms_ring.begin(), h.frame_ms_ring.begin() + h.frame_ms_count);
            std::sort(sorted.begin(), sorted.end());
            p50 = sorted[sorted.size() / 2];
            p95 = sorted[std::min((sorted.size() * 95) / 100, sorted.size() - 1)];
        }

        AsaQueueBenchmarkStats qst{};
        qst.struct_size = sizeof(qst);
        if (h.bridge_attached && h.fn_stats) h.fn_stats(&qst);

        char metrics[384];
        std::snprintf(
            metrics, sizeof(metrics),
            "\n--- Live Native Benchmarks ---\n"
            "BridgeAttached: %s | NativeMods: %llu\n"
            "GL Tick: p50=%.2fms p95=%.2fms | LuaMem: %.1fKB (peak %.1fKB)\n"
            "Queue: drained=%llu p50=%lluus p95=%lluus denied=%llu timeout=%llu",
            h.bridge_attached ? "true" : "false",
            static_cast<unsigned long long>(qst.active_native_modules),
            p50, p95,
            h.vm->memory_used_bytes() / 1024.0,
            h.vm->memory_peak_bytes() / 1024.0,
            static_cast<unsigned long long>(qst.total_drained),
            static_cast<unsigned long long>(qst.latency_p50_us),
            static_cast<unsigned long long>(qst.latency_p95_us),
            static_cast<unsigned long long>(qst.total_cap_denied),
            static_cast<unsigned long long>(qst.total_timed_out)
        );
        std::lock_guard<std::mutex> lock(h.hud_mu);
        h.cached_hud = sim_text + metrics;
    }
}

JNIEXPORT jstring JNICALL
Java_com_asaforge_sandbox_lua_SandboxLuaActivity_nativeReadHudSnapshot(JNIEnv* env, jobject) {
    std::lock_guard<std::mutex> lock(host().hud_mu);
    return env->NewStringUTF(host().cached_hud.c_str());
}

JNIEXPORT void JNICALL
Java_com_asaforge_sandbox_lua_SandboxLuaActivity_nativeDetachHost(JNIEnv*, jobject) {
    auto& h = host();
    if (h.bridge_attached && h.fn_detach) {
        h.fn_detach();
        h.bridge_attached = false;
    }
}

}  // extern "C"
