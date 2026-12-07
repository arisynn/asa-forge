/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
#include "asaforge/asa_native_abi.h"
#include "asaforge/asa_lua_host_helper.hpp"
#include "asaforge/asa_plugin_host_helper.hpp"

#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

namespace {

int32_t host_exec_cb(
    void* ud,
    const char* module_id,
    const char* cmd,
    const char* payload,
    char* out_buf,
    size_t out_cap,
    size_t* out_len
) {
    auto* vm = static_cast<asaforge::HostOwnedLuaVm*>(ud);
    std::string res;
    int32_t rc = vm->invoke_dispatcher("asa_dispatch", module_id, cmd, payload, res);
    const size_t copy_n = std::min(res.size(), out_cap > 0 ? out_cap - 1 : 0);
    if (out_buf && out_cap > 0) {
        std::memcpy(out_buf, res.data(), copy_n);
        out_buf[copy_n] = '\0';
    }
    if (out_len) *out_len = copy_n;
    return rc;
}

int32_t host_load_cb(void* ud, const char*, const char* script_name, const char* src) {
    auto* vm = static_cast<asaforge::HostOwnedLuaVm*>(ud);
    std::string err;
    return vm->load_and_run_chunk(script_name, src, &err);
}

}  // namespace

int main() {
    // 1. Verify restricted Lua 5.4.7 VM (Revision #3): os, io, package, debug, dofile MUST be nil!
    asaforge::HostOwnedLuaVm vm(2u * 1024u * 1024u);  // 2 MB memory cap
    std::string err;
    int32_t rc = vm.load_and_run_chunk(
        "sandbox_check",
        "assert(os == nil, 'os must be blocked')\n"
        "assert(io == nil, 'io must be blocked')\n"
        "assert(package == nil, 'package must be blocked')\n"
        "assert(debug == nil, 'debug must be blocked')\n"
        "assert(dofile == nil, 'dofile must be blocked')\n"
        "assert(loadfile == nil, 'loadfile must be blocked')\n"
        "assert(math.floor(3.7) == 3)\n"
        "count = 0\n"
        "function asa_dispatch(mod, cmd, payload)\n"
        "  count = count + 1\n"
        "  if cmd == 'sim.loop' then while true do end end\n"
        "  if cmd == 'sim.oom' then local t = {}; for i=1,100000 do t[i] = string.rep('A', 256) end end\n"
        "  return '{\"ok\":true,\"count\":' .. tostring(count) .. '}'\n"
        "end\n",
        &err
    );
    assert(rc == ASA_OK && "Restricted Lua init failed");

    // 2. Verify instruction-budget hook catches infinite loops cleanly
    std::string res;
    rc = vm.invoke_dispatcher("asa_dispatch", "mod.test", "sim.loop", "{}", res, 50000);
    assert(rc == ASA_ERR_LUA_BUDGET && "Infinite loop MUST trigger ASA_ERR_LUA_BUDGET");

    // 3. Verify custom lua_Alloc memory cap catches OOM cleanly without crashing process
    rc = vm.invoke_dispatcher("asa_dispatch", "mod.test", "sim.oom", "{}", res, 500000);
    assert(rc == ASA_ERR_LUA_MEMORY && "Memory flood MUST trigger ASA_ERR_LUA_MEMORY");
    assert(vm.oom_rejections() > 0);

    // 4. Attach single-owner Lua executor to libasa_bridge_native queue
    AsaLuaHostExecutor exec{};
    exec.struct_size = sizeof(exec);
    exec.abi_version = ASA_NATIVE_ABI_VERSION;
    exec.lua_version_num = 504;
    exec.capability_flags = ASA_CAP_LUA_54 | ASA_CAP_ITEM_SPAWN | ASA_CAP_SIM_SPEED;
    exec.host_user_data = &vm;
    exec.exec_command = &host_exec_cb;
    exec.load_script = &host_load_cb;
    assert(asa_bridge_host_attach(&exec) == ASA_OK);

    // 5. Register command capability requirements & per-module granted capabilities (Revision #6)
    assert(asa_bridge_register_command_cap("sim.spawn_item", ASA_CAP_ITEM_SPAWN) == ASA_OK);
    assert(asa_bridge_register_command_cap("sim.set_speed", ASA_CAP_SIM_SPEED) == ASA_OK);
    assert(asa_bridge_register_module_caps("mod.authorized", ASA_CAP_ITEM_SPAWN | ASA_CAP_SIM_SPEED) == ASA_OK);
    assert(asa_bridge_register_module_caps("mod.limited", ASA_CAP_ITEM_SPAWN) == ASA_OK);

    // Test capability denial on unauthorized command
    uint64_t req_denied = 0;
    assert(asa_bridge_enqueue_command("mod.limited", "sim.set_speed", "{}", 2000, &req_denied) == ASA_OK);
    asa_bridge_drain_frame(0.016, 8);
    AsaQueueBenchmarkStats st{};
    st.struct_size = sizeof(st);
    asa_bridge_get_queue_stats(&st);
    assert(st.total_cap_denied == 1 && "Unauthorized command MUST be denied");

    // Test TTL timeout (1 ms TTL + 5 ms sleep)
    uint64_t req_to = 0;
    assert(asa_bridge_enqueue_command("mod.authorized", "sim.spawn_item", "{}", 1, &req_to) == ASA_OK);
    std::this_thread::sleep_for(std::chrono::milliseconds(6));
    asa_bridge_drain_frame(0.016, 8);
    asa_bridge_get_queue_stats(&st);
    assert(st.total_timed_out == 1 && "Expired command MUST trigger ASA_ERR_TIMEOUT");

    // Test cancellation
    uint64_t req_cancel = 0;
    assert(asa_bridge_enqueue_command("mod.authorized", "sim.spawn_item", "{}", 5000, &req_cancel) == ASA_OK);
    assert(asa_bridge_cancel_command(req_cancel) == ASA_OK);
    asa_bridge_drain_frame(0.016, 8);
    asa_bridge_get_queue_stats(&st);
    assert(st.total_cancelled >= 1 && "Cancelled command MUST not execute");

    // Test bounded queue overflow (128 capacity)
    for (int i = 0; i < 128; ++i) {
        uint64_t r = 0;
        assert(asa_bridge_enqueue_command("mod.authorized", "sim.spawn_item", "{}", 5000, &r) == ASA_OK);
    }
    uint64_t overflow_req = 0;
    assert(asa_bridge_enqueue_command("mod.authorized", "sim.spawn_item", "{}", 5000, &overflow_req) == ASA_ERR_QUEUE_FULL);
    asa_bridge_drain_frame(0.016, 200);

    // 6. Concurrent 4-thread producer stress & 50,000-command benchmark (ASan/UBSan verified!)
    const int PRODUCER_THREADS = 4;
    const int PER_THREAD_CMDS = 12500;
    const int TOTAL_CMDS = PRODUCER_THREADS * PER_THREAD_CMDS;
    auto t0 = std::chrono::steady_clock::now();
    std::vector<std::thread> producers;
    producers.reserve(PRODUCER_THREADS);
    for (int t = 0; t < PRODUCER_THREADS; ++t) {
        producers.emplace_back([&]() {
            for (int i = 0; i < PER_THREAD_CMDS; ++i) {
                uint64_t r = 0;
                while (asa_bridge_enqueue_command("mod.authorized", "sim.spawn_item", "{\"id\":\"forge_shard\"}", 5000, &r) == ASA_ERR_QUEUE_FULL) {
                    std::this_thread::yield();
                }
            }
        });
    }
    int drained = 0;
    while (drained < TOTAL_CMDS) {
        drained += static_cast<int>(asa_bridge_drain_frame(0.016, 64));
    }
    for (auto& th : producers) th.join();
    auto t1 = std::chrono::steady_clock::now();
    const double elapsed_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

    asa_bridge_get_queue_stats(&st);
    std::printf(
        "NATIVE_LUA_BENCHMARK_OK threads=%d cmds=%d elapsed_ms=%.2f throughput_cmds_per_sec=%.0f "
        "p50_us=%llu p95_us=%llu max_us=%llu lua_mem_kb=%.1f peak_kb=%.1f "
        "cap_denied=%llu timed_out=%llu cancelled=%llu dropped_full=%llu\n",
        PRODUCER_THREADS,
        TOTAL_CMDS,
        elapsed_ms,
        TOTAL_CMDS / (elapsed_ms / 1000.0),
        static_cast<unsigned long long>(st.latency_p50_us),
        static_cast<unsigned long long>(st.latency_p95_us),
        static_cast<unsigned long long>(st.latency_max_us),
        vm.memory_used_bytes() / 1024.0,
        vm.memory_peak_bytes() / 1024.0,
        static_cast<unsigned long long>(st.total_cap_denied),
        static_cast<unsigned long long>(st.total_timed_out),
        static_cast<unsigned long long>(st.total_cancelled),
        static_cast<unsigned long long>(st.total_dropped_full)
    );

    asa_bridge_host_detach();

    // 7. Verify non-Lua C++17 NativePluginHostAdapter (multi-engine contract without Lua!)
    asaforge::NativePluginHostAdapter plugin_host;
    std::atomic<int> plugin_hits{0};
    plugin_host.register_handler("plugin.set_gamma", [&](const std::string&, const std::string&, std::string& out) {
        plugin_hits.fetch_add(1);
        out = "{\"gamma\":1.2}";
        return ASA_OK;
    });
    AsaLuaHostExecutor plugin_exec = plugin_host.build_executor(ASA_CAP_ENGINE_GENERIC_GL);
    assert(asa_bridge_host_attach(&plugin_exec) == ASA_OK);
    assert(asa_bridge_register_module_caps("mod.gfx", ASA_CAP_ENGINE_GENERIC_GL | ASA_CAP_ENGINE_PLUGIN_BRIDGE) == ASA_OK);
    uint64_t preq = 0;
    assert(asa_bridge_enqueue_command("mod.gfx", "plugin.set_gamma", "{\"gamma\":1.2}", 5000, &preq) == ASA_OK);
    assert(asa_bridge_drain_frame(0.016, 4) == 1);
    assert(plugin_hits.load() == 1 && "Non-Lua NativePluginHostAdapter MUST dispatch command");
    asa_bridge_host_detach();

    // 8. Regression tests (v2.2.4 audit): null args, missing .so cleanup, and re-entrant load_script (no deadlock!)
    assert(asa_bridge_load_native_module(nullptr, "libmissing.so", "{}") == ASA_ERR_INVALID_ARG);
    assert(asa_bridge_load_native_module("mod.null", nullptr, "{}") == ASA_ERR_INVALID_ARG);
    assert(asa_bridge_load_native_module("mod.missing", "libasa_nonexistent_test_999.so", "{}") == ASA_ERR_NOT_FOUND);
    assert(asa_bridge_load_lua_module_script(nullptr, "a.lua", "return 1") == ASA_ERR_INVALID_ARG);
    assert(asa_bridge_load_lua_module_script("mod.x", "", "return 1") == ASA_ERR_INVALID_ARG);

    struct ReentrantCtx {
        int calls = 0;
        int32_t cap_rc = -1;
    } rctx{};
    AsaLuaHostExecutor reentrant_exec{};
    reentrant_exec.struct_size = sizeof(reentrant_exec);
    reentrant_exec.abi_version = ASA_NATIVE_ABI_VERSION;
    reentrant_exec.lua_version_num = 504;
    reentrant_exec.capability_flags = ASA_CAP_LUA_54;
    reentrant_exec.host_user_data = &rctx;
    reentrant_exec.exec_command = [](void*, const char*, const char*, const char*, char*, size_t, size_t*) -> int32_t {
        return ASA_OK;
    };
    reentrant_exec.load_script = [](void* ud, const char*, const char*, const char*) -> int32_t {
        auto* c = static_cast<ReentrantCtx*>(ud);
        c->calls++;
        AsaHostCapabilities caps{};
        caps.struct_size = sizeof(caps);
        // Would deadlock if asa_bridge_load_lua_module_script held state().mu during load_script!
        c->cap_rc = asa_bridge_get_capabilities(&caps);
        return ASA_OK;
    };
    assert(asa_bridge_host_attach(&reentrant_exec) == ASA_OK);
    assert(asa_bridge_load_lua_module_script("mod.reentrant", "boot.lua", "return 1") == ASA_OK);
    assert(rctx.calls == 1 && rctx.cap_rc == ASA_OK && "Re-entrant load_script must not deadlock");
    asa_bridge_host_detach();

    asa_bridge_shutdown_all();
    return 0;
}
