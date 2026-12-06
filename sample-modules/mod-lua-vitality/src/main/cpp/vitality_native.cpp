/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
#include "asaforge/asa_native_abi.h"

#include <atomic>
#include <cstdio>

namespace {

const AsaHostApi* g_host = nullptr;
std::atomic<uint64_t> g_ticks{0};
std::atomic<bool> g_host_ready{false};

int32_t mod_on_init(const AsaHostApi* host, const char* module_id, const char* /*config_json*/) {
    g_host = host;
    if (g_host && g_host->log_message) {
        g_host->log_message(g_host, ASA_LOG_INFO, module_id, "libasa_vitality.so initialized via Asa Native C ABI v1");
    }
    return ASA_OK;
}

void mod_on_host_ready(const AsaHostCapabilities* caps) {
    g_host_ready.store(true);
    if (g_host && g_host->log_message && caps) {
        char buf[160];
        std::snprintf(buf, sizeof(buf), "Host ready! lua=%u caps=0x%llx gen=%llu",
                      caps->lua_version_num,
                      static_cast<unsigned long long>(caps->capability_flags),
                      static_cast<unsigned long long>(caps->session_generation));
        g_host->log_message(g_host, ASA_LOG_INFO, "com.asaforge.mod.lua_vitality", buf);
    }
}

void mod_on_host_detached(void) {
    g_host_ready.store(false);
}

int32_t mod_on_tick(double /*dt_seconds*/, uint64_t /*frame_index*/) {
    g_ticks.fetch_add(1, std::memory_order_relaxed);
    return ASA_OK;
}

void mod_on_command_result(uint64_t /*req_id*/, int32_t /*status*/, const char* /*result_json*/) {}

void mod_on_shutdown(void) {
    g_host_ready.store(false);
    g_host = nullptr;
}

const AsaNativeModuleDescriptor g_descriptor{
    sizeof(AsaNativeModuleDescriptor),
    ASA_NATIVE_ABI_VERSION,
    "com.asaforge.mod.lua_vitality",
    &mod_on_init,
    &mod_on_host_ready,
    &mod_on_host_detached,
    &mod_on_tick,
    &mod_on_command_result,
    &mod_on_shutdown
};

}  // namespace

extern "C" ASA_EXPORT const AsaNativeModuleDescriptor* asa_native_module_entry(void) {
    return &g_descriptor;
}
